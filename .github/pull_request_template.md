## What changed

## How it was tested
- [ ] `python3 -m unittest discover -s tests`
- [ ] New/changed rules have a true-positive **and** a look-alike negative in `tests/test_rules_corpus.py`
- [ ] `python3 tools/gen_catalog.py` (rule catalog in sync)
- [ ] No real secrets, personal data or local paths added
- [ ] If `SKILL.md` changed: agent, prompt and outcome of a manual run
