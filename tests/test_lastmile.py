"""Benchmark + unit tests for the LastMile scanner.

Secret-looking values are assembled at run time so this repository never
contains strings that secret scanners (or GitHub push protection) would flag.
"""
import base64
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills/lastmile-audit/scripts/lastmile.py"
spec = importlib.util.spec_from_file_location("lastmile", SCRIPT)
lm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lm)

FAKE = "Z9" * 14  # 28 chars of fake key material


def fake_jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'iss': 'supabase', 'role': role})}.{'s1gnature' * 3}"


def git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_NOSYSTEM": "1"})


def scan(path, *extra):
    out = Path(tempfile.mkdtemp())
    code = lm.main(["scan", str(path), "--out", str(out), "--builtin-only", *extra])
    return code, json.loads((out / "findings.json").read_text(encoding="utf-8")), out


class VulnShopBenchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.proj = cls.tmp / "vuln-shop"
        shutil.copytree(ROOT / "fixtures/vuln-shop", cls.proj)
        # Secret leaked in an old commit, then "deleted" (still in history).
        git(cls.proj, "init", "-q")
        (cls.proj / ".env").write_text("STRIPE_KEY=sk_" + "test_" + FAKE + "\n")
        git(cls.proj, "add", "-A")
        git(cls.proj, "commit", "-qm", "init")
        (cls.proj / ".env").write_text(
            "STRIPE_KEY=sk_" + "live_" + FAKE + "\n"
            "SUPABASE_SERVICE_ROLE=" + fake_jwt("service_role") + "\n"
            "SUPABASE_ANON=" + fake_jwt("anon") + "\n")
        (cls.proj / "src/config.js").write_text(
            "export const claudeKey = 'sk-" + "ant-api03-" + FAKE + "';\n"
            "// lastmile-ignore: LM-SEC-013 documented test fixture\n"
            "export const dbPassword = 'Hunter2Hunter2Hunter2x';\n")
        (cls.proj / "server/key.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----\n")
        git(cls.proj, "add", "-A")
        git(cls.proj, "commit", "-qm", "rotate key")
        cls.code, cls.doc, cls.out = scan(cls.proj)
        cls.rules = {f["rule"] for f in cls.doc["findings"] if f["status"] == "open"}

    def test_recall_on_planted_vulns(self):
        expected = json.loads((ROOT / "fixtures/vuln-shop/expected.json").read_text(encoding="utf-8"))
        missing = sorted(set(expected["must_find"]) - self.rules)
        self.assertEqual(missing, [], f"scanner missed planted issues: {missing}")

    def test_history_secret(self):
        hist = [f for f in self.doc["findings"] if f.get("origin") == "history"]
        self.assertIn("LM-SEC-004", {f["rule"] for f in hist})

    def test_no_secret_values_in_outputs(self):
        for name in ("findings.json", "findings.sarif"):
            text = (self.out / name).read_text(encoding="utf-8")
            self.assertNotIn(FAKE, text, name)
            self.assertNotIn(fake_jwt("service_role"), text, name)

    def test_anon_key_not_flagged(self):
        self.assertEqual(sum(f["rule"] == "LM-SEC-010" for f in self.doc["findings"]), 1)

    def test_suppression_is_reported_not_hidden(self):
        sup = [f for f in self.doc["findings"] if f["status"] == "suppressed"]
        self.assertEqual([f["rule"] for f in sup], ["LM-SEC-013"])
        self.assertEqual(self.doc["summary"]["suppressed"], 1)

    def test_gate_and_exit_code(self):
        self.assertEqual(self.doc["scanner_gate"], "BLOCKED")
        self.assertEqual(self.code, 1)
        self.assertEqual(self.doc["release_status"], "NOT_ASSESSED")

    def test_profile(self):
        p = self.doc["profile"]
        self.assertTrue(p["firebase"] and p["supabase"])
        for m in ("business-logic", "ai-agent", "firebase", "supabase"):
            self.assertIn(m, p["modules"])

    def test_sarif_valid_shape(self):
        s = json.loads((self.out / "findings.sarif").read_text(encoding="utf-8"))
        self.assertEqual(s["version"], "2.1.0")
        self.assertEqual(len(s["runs"][0]["results"]), len(self.doc["findings"]))


class CleanShopFalsePositives(unittest.TestCase):
    def test_no_blocking_findings(self):
        code, doc, _ = scan(ROOT / "fixtures/clean-shop", "--no-history")
        noisy = [(f["rule"], f["file"], f["line"]) for f in doc["findings"]
                 if f["status"] == "open" and f["severity"] in ("critical", "high", "medium")]
        self.assertEqual(noisy, [], "false positives on secure code")
        self.assertEqual(code, 0)


class VerifyFlow(unittest.TestCase):
    def test_fixed_open_new(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "server").mkdir()
        app = tmp / "server/app.js"
        app.write_text("app.post('/a', (req,res) => charge(req.body.price));\n"
                       "app.post('/b', (req,res) => db.update(req.body));\n")
        out = tmp / "out"
        lm.main(["scan", str(tmp), "--out", str(out), "--builtin-only", "--fail-on", "none"])
        app.write_text("app.post('/a', (req,res) => charge(lookupPrice(req.body.sku)));\n"
                       "\n\napp.post('/b', (req,res) => db.update(req.body));\n"
                       "app.get('/c', (req,res) => res.send(eval(req.query.x)));\n")
        lm.main(["verify", str(tmp), "--out", str(out), "--builtin-only", "--fail-on", "none"])
        v = json.loads((out / "findings.json").read_text(encoding="utf-8"))["verify"]
        v = {k: [f for f in fs if f["file"] != "(project)"] for k, fs in v.items() if isinstance(fs, list)}
        self.assertEqual([f["rule"] for f in v["fixed"]], ["LM-BIZ-001"])
        self.assertEqual([f["rule"] for f in v["still_open"]], ["LM-AC-001"])  # survives line move
        self.assertEqual([f["rule"] for f in v["new"]], ["LM-INJ-003"])

    def test_verify_without_baseline(self):
        tmp = Path(tempfile.mkdtemp())
        self.assertEqual(lm.main(["verify", str(tmp), "--out", str(tmp / "o"), "--builtin-only"]), 2)


class LessonsFromAgentRuns(unittest.TestCase):
    """False positives found when a real agent refactored the vulnerable fixture."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "server").mkdir()
        (self.tmp / "functions").mkdir()
        (self.tmp / "supabase/migrations").mkdir(parents=True)
        (self.tmp / "package.json").write_text('{"dependencies":{"@supabase/supabase-js":"2"}}')

    def rules(self):
        _, doc, _ = scan(self.tmp, "--no-history")
        return {f["rule"] for f in doc["findings"] if f["status"] == "open"}

    def test_webhook_verified_in_another_file(self):
        (self.tmp / "server/app.js").write_text("const stripe = require('stripe')();\napp.post('/api/webhook', h.webhook);\n")
        (self.tmp / "server/handlers.js").write_text("exports.webhook = (req) => stripe.webhooks.constructEvent(req.body, s, k);\n")
        self.assertNotIn("LM-BIZ-003", self.rules())

    def test_oncall_handler_factory_not_flagged_but_inline_is(self):
        (self.tmp / "functions/index.js").write_text("exports.a = onCall(makeAddCredits({ db }));\n")
        self.assertNotIn("LM-FB-005", self.rules())
        (self.tmp / "functions/index.js").write_text("exports.a = onCall(async (request) => { return 1; });\n")
        self.assertIn("LM-FB-005", self.rules())

    def test_dropped_policy_not_reported(self):
        (self.tmp / "supabase/migrations/001.sql").write_text(
            'create table public.p (id int);\nalter table public.p enable row level security;\n'
            'create policy "anyone can edit" on public.p for update using (true);\n')
        self.assertIn("LM-SB-002", self.rules())
        (self.tmp / "supabase/migrations/002.sql").write_text('drop policy "anyone can edit" on public.p;\n')
        self.assertNotIn("LM-SB-002", self.rules())

    def test_markdown_mentions_are_not_findings(self):
        (self.tmp / "LASTMILE-REPORT.md").write_text("Rotate VITE_OPENAI_API_KEY now.\n")
        (self.tmp / "NOTES.md").write_text("We used to have NEXT_PUBLIC_STRIPE_SECRET here.\n")
        self.assertNotIn("LM-SEC-012", self.rules())

    def test_verify_treats_moved_code_as_still_open(self):
        (self.tmp / "server/index.js").write_text("app.post('/p', async (req, res) => res.send(await fetch(req.body.url)));\n")
        out = self.tmp / "out"
        lm.main(["scan", str(self.tmp), "--out", str(out), "--builtin-only", "--fail-on", "none"])
        (self.tmp / "server/index.js").write_text("require('./app');\n")
        (self.tmp / "server/app.js").write_text("\n\napp.post('/p', async (req, res) => res.send(await fetch(req.body.url)));\n")
        lm.main(["verify", str(self.tmp), "--out", str(out), "--builtin-only", "--fail-on", "none"])
        v = json.loads((out / "findings.json").read_text(encoding="utf-8"))["verify"]
        self.assertEqual([f["rule"] for f in v["new"]], [])
        self.assertIn("LM-INJ-005", [f["rule"] for f in v["still_open"]])


def tree_hash(root, skip=()):
    import hashlib
    out = {}
    for p in sorted(Path(root).rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not any(rel == s or rel.startswith(s + "/") for s in skip):
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class ReadOnlyGuarantee(unittest.TestCase):
    """Audit mode must not modify the project: the scanner only writes inside its output dir."""

    def test_scan_and_verify_do_not_touch_project_files(self):
        tmp = Path(tempfile.mkdtemp()) / "p"
        shutil.copytree(ROOT / "fixtures/vuln-shop", tmp)
        git(tmp, "init", "-q")
        git(tmp, "add", "-A")
        git(tmp, "commit", "-qm", "x")
        before = tree_hash(tmp)
        lm.main(["scan", str(tmp), "--fail-on", "none"])
        lm.main(["verify", str(tmp), "--fail-on", "none"])
        after = tree_hash(tmp, skip=(".lastmile",))
        self.assertEqual(before, after)
        added = {p.relative_to(tmp).parts[0] for p in tmp.rglob("*") if p.is_file()} - {p.split("/")[0] for p in before}
        self.assertEqual(added, {".lastmile"})
        status = subprocess.run(["git", "-C", str(tmp), "status", "--porcelain"], capture_output=True, text=True).stdout
        self.assertEqual(status.strip(), "", "output dir must be self-ignored")

    def test_external_out_dir_leaves_project_byte_identical(self):
        tmp = Path(tempfile.mkdtemp()) / "p"
        shutil.copytree(ROOT / "fixtures/clean-shop", tmp)
        before = tree_hash(tmp)
        lm.main(["scan", str(tmp), "--out", str(tmp.parent / "out"), "--fail-on", "none"])
        self.assertEqual(before, tree_hash(tmp))


class Units(unittest.TestCase):
    def test_redact(self):
        self.assertEqual(lm.redact("abcdefgh"), "abcd…[REDACTED]")

    def test_placeholders_ignored(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "config.py").write_text("API_KEY = 'your-api-key-here-123'\nSECRET = os.environ['X']\n"
                                       "password = 'changeme12345'\n")
        _, doc, _ = scan(tmp, "--no-history")
        self.assertFalse([f for f in doc["findings"] if f["module"] == "secrets"])

    def test_client_vs_server(self):
        self.assertTrue(lm.is_client_file("src/components/A.tsx", ""))
        self.assertFalse(lm.is_client_file("src/app/api/pay/route.ts", ""))
        self.assertFalse(lm.is_client_file("src/server.js", "const app = express();"))
        self.assertTrue(lm.is_client_file("lib/main.dart", ""))

    def test_external_tools_never_claim_pass_when_missing(self):
        tmp = Path(tempfile.mkdtemp())
        res = lm.run_external(tmp, tmp / "o", allow_network=False)
        net = [r for r in res if lm.EXTERNAL[r["check"]]["network"]]
        self.assertTrue(all(r["state"] == "NOT_RUN" for r in net))
        self.assertEqual(lm.gate([], res), "REVIEW")

    def test_skill_files_consistent(self):
        skill = (ROOT / "skills/lastmile-audit/SKILL.md").read_text(encoding="utf-8")
        refs = ROOT / "skills/lastmile-audit/references"
        for f in refs.glob("*.md"):
            self.assertIn(f"references/{f.name}", skill, f"{f.name} not referenced from SKILL.md")
            self.assertFalse(f.read_text(encoding="utf-8").startswith("---"), f"{f.name} must not have skill frontmatter")
        self.assertNotIn("SECURITY-RELEASE-REPORT", skill + "".join(p.read_text(encoding="utf-8") for p in refs.glob("*.md")))
        rule_ids = {r["id"] for r in lm.SECRET_RULES + lm.PATTERN_RULES + lm.FIRESTORE_RULES}
        catalog = (refs / "rule-catalog.md").read_text(encoding="utf-8")
        for rid in rule_ids:
            self.assertIn(rid, catalog, f"{rid} missing from rule-catalog.md")


if __name__ == "__main__":
    unittest.main()
