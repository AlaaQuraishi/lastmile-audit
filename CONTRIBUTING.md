# Contributing to LastMile Audit

Thanks for helping make AI-built apps safer to ship. Issues and pull requests are welcome.

## Ground rules

- **No real secrets, ever**, even revoked ones. Build secret-shaped test values at run time (see `tests/test_rules_corpus.py`), so the repository never trips secret scanners or GitHub push protection.
- **Zero dependencies.** The scanner must run on a clean Python 3.9+ with the standard library only.
- **Safety first.** Nothing may make the scanner execute project code, touch the network without `--allow-network`, or write outside its output directory.
- Keep PRs focused, and describe the user-visible change.

## Setup

```bash
git clone https://github.com/AlaaQuraishi/lastmile-audit && cd lastmile-audit
python3 -m unittest discover -s tests -v
```

## Adding or changing a rule

1. Add it to the rule tables in `skills/lastmile-audit/scripts/lastmile.py` with an ID (`LM-<AREA>-<NNN>`, never reuse one), a severity, a module, a confidence (`confirmed` / `likely` / `suspected`) and a one-line fix direction.
2. Add **at least one true positive and one look-alike negative** to `CASES` in `tests/test_rules_corpus.py`. The suite fails if any rule has no positive case.
3. If it is a common pattern in AI-generated apps, plant it in `fixtures/vuln-shop` and add the ID to `expected.json`. Make sure `fixtures/clean-shop` stays free of critical, high and medium findings.
4. Run `python3 tools/gen_catalog.py` to regenerate `references/rule-catalog.md` (CI checks it is in sync).
5. If the rule needs judgement, update the matching module checklist in `skills/lastmile-audit/references/`.

**Severity guide:**
- **critical:** directly exploitable by anyone, with data or money at stake.
- **high:** exploitable with low effort, or by any signed-in user.
- **medium:** needs context to confirm, or has limited impact.
- **low / info:** hygiene.

## Changing the skill (`SKILL.md`)

Keep the ground rules intact: audit is read-only by default; no deploy, push, credential rotation or production changes; secrets are never printed. If you change agent behaviour, describe how you validated it (agent, model, prompt, outcome) in the PR.

## Release checklist

- Versions agree in `plugin.json`, `marketplace.json`, `SKILL.md` metadata and `lastmile.py` (CI checks this).
- `CHANGELOG.md` is updated and the tag is `vX.Y.Z`.
- The demo runs: `python3 demo/run_demo.py`.

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
