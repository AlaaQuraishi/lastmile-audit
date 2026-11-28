# Roadmap

## v0.2: Public Beta (this release)
- [x] Zero-dependency scanner (53 rules), git-history secrets, SARIF, baseline diff, redaction everywhere
- [x] Skill: audit / fix / verify modes, required module checklists, single report format
- [x] Benchmarks + per-rule false-positive and false-negative corpus; real-world calibration
- [x] Install: Claude Code marketplace, `npx skills`, `install.sh`, `install.ps1`, GitHub Action
- [ ] Field trials on real projects before tagging (see RELEASE-READINESS.md)
- [ ] End-to-end run on Codex

## v0.3: deeper proof
- Generate ready-to-run `@firebase/rules-unit-testing` and Supabase RLS test suites from detected collections and roles.
- Route inventory: every server route, function and server action with its detected auth guard.
- Scan built bundles (`dist/`, `.next/static`, APK/IPA) for secrets that only appear after build.
- Flutter / React Native rules: insecure token storage, deep links.

## v0.4: teams & CI
- PR mode: changed files only, PR comments, block merge on new criticals.
- `lastmile.config.json`: severity overrides, accepted risks with owner and expiry.
- Verified badge generated only from a verified report.

## v1.0
- Public benchmark suite with published recall and false-positive numbers per release; documentation site; more translations.
