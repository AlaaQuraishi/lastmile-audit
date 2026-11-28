<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="LastMile Audit: Security before you ship." width="520">
  </picture>
</p>

<p align="center">
  <b>The final pre-release security gate for apps built with AI.</b><br>
  Find → prove → fix → verify, inside Claude Code, Codex and other coding agents.
</p>

<p align="center">
  <a href="https://github.com/AlaaQuraishi/lastmile-audit/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/AlaaQuraishi/lastmile-audit/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-0.2.0-54CBFF">
  <img alt="Status" src="https://img.shields.io/badge/status-public%20beta-F59E0B">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-080B10"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-253D50">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-0-54CBFF">
</p>

<p align="center"><a href="README.ar.md">العربية</a> · <a href="#install">Install</a> · <a href="#usage">Usage</a> · <a href="#demo">Demo</a> · <a href="#known-limitations">Limitations</a></p>

---

AI coding agents ship features fast, and they keep repeating the same security mistakes:
- the **price comes from the browser**;
- **Firestore is still in test mode** and **Supabase tables have no RLS**;
- the **OpenAI key sits in a `VITE_` variable**;
- the `.env` that was "deleted" is **still in git history**;
- `/api/admin` checks **nothing**.

**LastMile Audit** is an [Agent Skill](https://code.claude.com/docs/en/skills) plus a zero-dependency scanner. Together they turn your coding agent into a careful pre-release security reviewer:

| Step | What happens |
|---|---|
| **1. Profile & scan** | Detects your stack (Next/React/Vue/Express/Flutter, Firebase, Supabase, Stripe, LLM SDKs) and runs 53 rules built for AI-generated apps, **including your git history**. |
| **2. Review** | The agent reads only the checklists that apply, confirms or dismisses each finding, and looks for what patterns can't catch: per-route authorization, tenant isolation, atomic coupons, webhook state machines. |
| **3. Prove** | Every finding it keeps gets a safe, local reproduction: a failing test (user B reads user A's order, tampered price, replayed webhook, open rules). |
| **4. Fix** *(only when you ask)* | Root-cause fixes on a separate `lastmile/fix-<date>` branch, one commit per area, with regression tests. Your UI and business logic stay as they are. |
| **5. Verify & report** | Re-scans against the baseline (*fixed / still open / new*), re-runs your tests, and writes `LASTMILE-REPORT.md` with a **BLOCKED / REVIEW / PASS** decision. |

> **Guardrails.** It never deploys, pushes, rotates keys, runs migrations or touches production. It never prints a secret value. Audit is the default mode and is read-only.

## Install

<a id="install"></a>

**Claude Code** (plugin marketplace)
```text
/plugin marketplace add AlaaQuraishi/lastmile-audit
/plugin install lastmile-audit@lastmile
```

**Claude Code, Codex, Cursor, Gemini CLI and more** (via [`skills`](https://github.com/vercel-labs/skills))
```bash
npx skills add AlaaQuraishi/lastmile-audit
```

**macOS / Linux** script
```bash
curl -fsSL https://raw.githubusercontent.com/AlaaQuraishi/lastmile-audit/main/install.sh | bash
```

**Windows** (PowerShell)
```powershell
irm https://raw.githubusercontent.com/AlaaQuraishi/lastmile-audit/main/install.ps1 | iex
```

The scripts install to `~/.claude/skills` (Claude Code) and `~/.agents/skills` (Codex and other agents that follow that convention). Options: `--agent claude|codex|all`, `--project` (current repo only), `--ref v0.2.0` (pin a version). Prefer to read before running? Download the script, inspect it, then run it.

**Requirements:** Python 3.9+ for the scanner. Nothing else. External scanners (Gitleaks, Semgrep, OSV-Scanner, `npm audit`) are used when installed, and are optional.

## Usage

<a id="usage"></a>

Open your project in your agent and ask:

> Run lastmile-audit on this project before release.

In Claude Code you can also type `/lastmile-audit` (from the plugin: `/lastmile-audit:lastmile-audit`).

| You say | Mode | What changes |
|---|---|---|
| "Is my app safe to ship?" / "audit only" | **audit** (default) | Nothing. Adds `LASTMILE-REPORT.md` and the self-ignored `.lastmile/` folder |
| "Audit and fix on a branch" | **fix** | New commits on `lastmile/fix-<date>`. No push, no deploy, migrations written but not run |
| "Verify the last audit" | **verify** | Re-scan vs baseline, re-run tests, update the report |

### The scanner on its own

```bash
python3 skills/lastmile-audit/scripts/lastmile.py detect ./my-app          # stack profile + applicable modules
python3 skills/lastmile-audit/scripts/lastmile.py scan   ./my-app          # writes ./my-app/.lastmile/
python3 skills/lastmile-audit/scripts/lastmile.py verify ./my-app          # fixed / still open / new vs baseline
python3 skills/lastmile-audit/scripts/lastmile.py scan   ./my-app --allow-network   # + semgrep / osv-scanner / npm audit
python3 skills/lastmile-audit/scripts/lastmile.py show   ./my-app/.env     # read a file with every secret value redacted
python3 skills/lastmile-audit/scripts/lastmile.py grep   "apiKey" ./my-app # search, redacted output
```

| Option | Meaning |
|---|---|
| `--fail-on critical\|high\|medium\|low\|none` | Exit `1` if open findings at/above this level exist (default `high`) |
| `--out DIR` | Write results outside the project (keeps it byte-identical) |
| `--no-history`, `--max-commits N` | Control the git-history secret scan |
| `--builtin-only` | Skip external tools |
| `--json` | Print `findings.json` to stdout |

Outputs: `findings.json`, `findings.sarif` (GitHub code scanning), and `baseline.json` (the first scan). Secret values are **redacted everywhere**: JSON, SARIF, terminal and raw external-tool reports.

**Suppressions** are explicit and always counted: `// lastmile-ignore: LM-INJ-002 sanitized by DOMPurify above`. **Exclusions** go in `.lastmileignore` (glob patterns), and every excluded path is printed in the output.

### GitHub Action

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }            # full history for the git-history secret scan
  - uses: AlaaQuraishi/lastmile-audit@v0.2.0
    with: { fail-on: high }             # results appear in the Security tab
```

## Demo

<a id="demo"></a>

`fixtures/vuln-shop` is a fake shop with **36 planted vulnerabilities** (synthetic data only). The demo scans it, applies the real fixes Claude Code wrote with this skill in fix mode, and verifies:

```bash
python3 demo/run_demo.py
```

| | critical | high | medium | low | gate |
|---|---|---|---|---|---|
| Before | 6 | 22 | 6 | 1 | BLOCKED |
| After the fix branch | 4 | 1 | 4 | 1 | BLOCKED |

**26 fixed, 0 new, and 21 of the agent's 21 regression tests pass.** The gate stays **BLOCKED**, and that is the correct result. The 5 remaining critical and high findings are secrets that live in git history: removing them from the code is not enough, so only the owner can clear them by revoking the keys. Full output: [`demo/output/`](demo/output). Real agent reports: [audit mode (EN)](docs/examples/audit-mode-report.en.md) · [fix mode (AR)](docs/examples/fix-mode-report.ar.md).

## What it covers

| Module | Examples of what it catches |
|---|---|
| Secrets & supply chain | Stripe, OpenAI, Anthropic, AWS, GitHub, Slack keys; private keys; service-account JSON; Supabase `service_role` JWTs (decoded, not guessed); secrets behind `NEXT_PUBLIC_`/`VITE_`/`EXPO_PUBLIC_`; committed `.env`; **secrets in git history**; missing lockfiles |
| Access control | Mass assignment, role/userId from the request body, `jwt.decode` without verify, `alg: none`, roles in `localStorage`, CORS `*` + credentials |
| Business logic | Client-sent prices/totals, client-set `paid`/plan/credits, unsigned Stripe and other webhooks |
| Input & platform | SQL/NoSQL injection, XSS sinks, `eval`/shell, SSRF, path traversal, TLS verification off, debug builds, cleartext traffic |
| AI features | LLM keys in the browser or app, `dangerouslyAllowBrowser`, user input in system prompts, executing model output, no rate limit (denial-of-wallet) |
| Firebase | Open or test-mode rules, any-signed-in-user writes, `{document=**}` catch-alls, open RTDB, `onCall` without auth, `onRequest` + Admin SDK without token check |
| Supabase | Tables without RLS, `USING (true)` write policies, public read policies, leaked `service_role` |

All 53 rules, with severity, confidence and fix direction: [`rule-catalog.md`](skills/lastmile-audit/references/rule-catalog.md).

## Known limitations

<a id="known-limitations"></a>

- **Not a certification.** A clean scan means "no automated blockers", not "secure". Pattern rules produce *suspected* findings, which the agent must confirm in the source code.
- **Static scanner.** It reads code and does not run your app. Dynamic proof comes from tests the agent writes and runs locally or against emulators.
- **Best coverage:** JS/TS (Next, React, Vue, Express), Firebase, Supabase, Stripe, and Flutter and Android configs. Python, Go and others get the generic rules plus the agent's review.
- **Agent quality varies.** The skill was validated end-to-end with Claude Code. Codex and the other `npx skills` targets have not yet been run end-to-end; see [RELEASE-READINESS.md](RELEASE-READINESS.md).
- **History scan is capped** at 2,000 commits by default (`--max-commits`). Shallow CI clones need `fetch-depth: 0`.
- **The audit costs agent tokens.** In our runs, audit mode took about 2 minutes (≈ $0.5–0.7) and fix mode about 6–7 minutes (≈ $1.6) on the benchmark app. Real projects cost more.

## Development

```bash
python3 -m unittest discover -s tests -v     # 27 tests; the corpus test alone runs ~100 per-rule FP/FN cases
python3 tools/gen_catalog.py                 # regenerate the rule catalog after changing rules
python3 demo/run_demo.py                     # before/after demo
node tools/brand/render.js                   # re-render brand assets (needs Playwright)
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule; every rule needs a true-positive and a look-alike negative test. See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE) © 2026 Alaa Quraishi
