# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - Public Beta (unreleased)

### Added
- Zero-dependency scanner `lastmile.py` (`detect` / `scan` / `verify`) with **53 rules** for AI-built apps:
  - secrets, including git history and Supabase `service_role` JWT decoding;
  - public env-prefix exposure;
  - access control and client-trusted prices and payments;
  - Stripe and generic webhooks;
  - Firebase rules and Cloud Functions;
  - Supabase RLS, including `drop policy` awareness;
  - injection;
  - AI keys in clients and denial-of-wallet.
- Outputs `findings.json`, SARIF 2.1.0 and a baseline. `verify` reports fixed / still open / new / newly suppressed, and tracks findings across moved code.
- Central redaction of secret values in every output (JSON, SARIF, stdout, raw external-tool reports).
- `.lastmileignore` for intentional fixtures. Excluded paths are always printed.
- Optional external tools (Gitleaks, Semgrep, OSV-Scanner, `npm audit`). Network tools are opt-in via `--allow-network`.
- Skill: modes (audit / fix / verify), required module checklists, a single report format (`LASTMILE-REPORT.md`), bilingual triggers, and `allowed-tools` / `${CLAUDE_SKILL_DIR}` support.
- Module references: access control, secrets and supply chain, business logic, input and platform, AI agents, Firebase, Supabase, rule catalog, report template.
- Benchmarks:
  - `fixtures/vuln-shop`: 36 planted issues, 100% recall required;
  - `fixtures/clean-shop`: false-positive guard;
  - a per-rule false-positive and false-negative corpus.
- Reproducible before/after demo (`demo/run_demo.py`) built on the real fixes from an agent fix-mode run.
- Installation:
  - Claude Code plugin marketplace;
  - `npx skills`;
  - `install.sh` / `install.ps1` (Claude Code → `~/.claude/skills`, Codex and others → `~/.agents/skills`);
  - a composite GitHub Action with SARIF upload.
- CI on Linux, Windows and macOS (Python 3.9 and 3.13), with installer smoke tests, manifest version checks, a self-audit and SHA-pinned actions.
- Brand assets, MIT license, security policy, contributing guide.

### Fixed during pre-release engineering
- Evidence lines could include a second secret on the same line, or a secret on a public-env-prefixed line. All evidence now passes through one sanitizer.
- The CORS wildcard + credentials rule never matched `origin: '*'` (regex word-boundary bug).
- The scanner flagged its own source and test files (service-account rule now JSON-only; tests and fixtures only get high-confidence key rules).
- Lockfile check pointed at a non-existent root `package.json`, and stack detection ignored `.lastmileignore`.
- False positives after real agent refactors: cross-file webhook verification, `onCall` handler factories, dropped Supabase policies, report files.
- Severity calibration on real projects: public reads (Firebase `allow read`, Supabase `SELECT USING (true)`) are medium, not critical.

## [0.1.0] - Prototype
- `SKILL.md`, seven Arabic checklists and a scanner dispatcher.
