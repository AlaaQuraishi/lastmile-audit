#!/usr/bin/env python3
"""LastMile Audit: before/after demo. No AI and no network needed.

1. Copies fixtures/vuln-shop (a fake shop with 36 planted vulnerabilities) to a temp dir.
2. Plants SYNTHETIC secrets (generated here; they are not real keys) and commits.
3. BEFORE: runs `lastmile.py scan`.
4. Applies demo/agent-fix.patch: the actual fixes Claude Code wrote in fix mode,
   minus files that held secrets, which are removed with `git rm` instead.
5. AFTER: runs `lastmile.py verify`. It shows fixed / still open / new.
6. Writes demo/output/{before.txt, after.txt, summary.md}.

Usage: python3 demo/run_demo.py
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "skills/lastmile-audit/scripts/lastmile.py"
OUT = ROOT / "demo/output"
FAKE = "Z9" * 14


def sh(cwd, *cmd, check=True):
    env = {**os.environ, "GIT_AUTHOR_NAME": "demo", "GIT_AUTHOR_EMAIL": "demo@example.invalid",
           "GIT_COMMITTER_NAME": "demo", "GIT_COMMITTER_EMAIL": "demo@example.invalid", "GIT_CONFIG_NOSYSTEM": "1",
           # fixed dates => identical commit IDs => byte-identical demo output on every run
           "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"}
    return subprocess.run(list(cmd), cwd=cwd, env=env, check=check, capture_output=True, text=True)


def fake_jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256'})}.{enc({'iss': 'supabase', 'role': role})}.{'s1gnature' * 3}"


def scanner(cwd, cmd, out_dir):
    p = subprocess.run([sys.executable, str(SCANNER), cmd, ".", "--out", str(out_dir), "--builtin-only", "--fail-on", "none"],
                       cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout.replace(str(out_dir), "<out>")
    # commit IDs depend on git version/environment; normalize them so the output is portable
    out = re.sub(r"(git-history:)[0-9a-f]{7,40}(:)", r"\1<commit>\2", out)
    return re.sub(r"( @ )[0-9a-f]{7,40}\b", r"\1<commit>", out)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="lastmile-demo-"))
    app = tmp / "shop"
    shutil.copytree(ROOT / "fixtures/vuln-shop", app, ignore=shutil.ignore_patterns("expected.json", "README.md"))
    sh(app, "git", "init", "-q")
    (app / ".env").write_text("STRIPE_KEY=sk_" + "test_" + FAKE + "\n")
    sh(app, "git", "add", "-A")
    sh(app, "git", "commit", "-qm", "initial")
    (app / ".env").write_text("STRIPE_KEY=sk_" + "live_" + FAKE + "\nSUPABASE_SERVICE_ROLE=" + fake_jwt("service_role") + "\n")
    (app / "src/config.js").write_text("export const claudeKey = 'sk-" + "ant-api03-" + FAKE + "';\n")
    (app / "server/key.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----\n")
    sh(app, "git", "add", "-A")
    sh(app, "git", "commit", "-qm", "ship it")

    out_dir = tmp / "lastmile-out"
    before = scanner(app, "scan", out_dir)

    sh(app, "git", "checkout", "-qb", "lastmile/fix-demo")
    sh(app, "git", "rm", "-q", "--cached", ".env")
    sh(app, "git", "rm", "-q", "src/config.js", "server/key.pem")
    applied = sh(app, "git", "apply", "--whitespace=nowarn", str(ROOT / "demo/agent-fix.patch"), check=False)
    if applied.returncode != 0:
        print("patch failed:", applied.stderr, file=sys.stderr)
        return 1
    (app / ".env").unlink()  # the owner moves real values to a secret manager and rotates them
    sh(app, "git", "add", "-A")
    sh(app, "git", "commit", "-qm", "security fixes (from Claude Code + lastmile-audit fix mode)")
    tests = subprocess.run(["node", "--test", "--test-reporter=tap", *sorted(str(p) for p in (app / "tests").glob("*.test.js"))],
                           cwd=app, capture_output=True, text=True) if shutil.which("node") else None
    after = scanner(app, "verify", out_dir)
    v = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
    ver = v["verify"]

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "before.txt").write_text(before, encoding="utf-8")
    (OUT / "after.txt").write_text(after, encoding="utf-8")
    test_line = "node not installed: tests NOT RUN"
    if tests is not None:
        summary_lines = [l for l in tests.stdout.splitlines() if l.startswith(("# tests", "# pass", "# fail"))]
        test_line = ", ".join(l[2:] for l in summary_lines) or "no TAP summary"
    b = json.loads((out_dir / "baseline.json").read_text(encoding="utf-8"))["summary"]
    a = v["summary"]
    md = [
        "# LastMile demo: before vs after",
        "",
        "| | critical | high | medium | low | gate |",
        "|---|---|---|---|---|---|",
        f"| Before | {b['critical']} | {b['high']} | {b['medium']} | {b['low']} | {json.loads((out_dir / 'baseline.json').read_text(encoding='utf-8'))['scanner_gate']} |",
        f"| After fix branch | {a['critical']} | {a['high']} | {a['medium']} | {a['low']} | {v['scanner_gate']} |",
        "",
        f"Verify: **{len(ver['fixed'])} fixed**, {len(ver['still_open'])} still open, {len(ver['new'])} new.",
        f"Regression tests written by the agent: {test_line}.",
        "",
        "What remains open after the code fix, and why:",
    ]
    for f in ver["still_open"]:
        why = ("owner must revoke/rotate: a deleted secret stays valid and stays in git history"
               if f["module"] == "secrets" else "documented, not fixed in this run (medium/low)")
        loc = re.sub(r"(git-history:)[0-9a-f]{7,40}(:)", r"\1<commit>\2", f["file"])
        md.append(f"- `{f['rule']}` {f['severity']} at `{loc}`: {f['title']}. {why}.")
    md += ["", "Reproduce: `python3 demo/run_demo.py`. Full outputs: `before.txt`, `after.txt`."]
    (OUT / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
