# LASTMILE-REPORT.md template

Write the report in the user's language. Never include secret values or real personal data.

```markdown
# LastMile Security Report: <project>

| | |
|---|---|
| Decision | **BLOCKED / REVIEW / PASS** (gate: LastMile v0.2 pre-release) |
| Mode | audit / fix / verify |
| Commit / branch | <sha> / <branch> |
| Environment | local / emulator / staging (synthetic data) |
| Date | <YYYY-MM-DD> |
| Stack & modules | <profile>; N/A modules with reason |
| Checklists read | access-control ✓, secrets ✓, input ✓, … (any not read = coverage gap) |
| Scanner | gate <…>; checks NOT_RUN: <…> |

## Summary (plain language)
3–5 sentences a non-security founder understands: what could go wrong for real users today and what changed.

## Owner actions required
- [ ] Rotate <secret type> leaked in <file / git history>, in <console location>
- [ ] Approve <data / schema / auth change>
- [ ] Decide on accepted risks below

## Findings
| ID | Severity | Status | Location | Issue | Evidence (redacted) | Fix | Test |
|---|---|---|---|---|---|---|---|
| F001 | Critical | Fixed / Open / Accepted / False positive | file:line | … | … | commit | test name |
| M01 | High | Open | file:line | found in manual review | … | … | … |

## Tests & checks
| Command / scenario | Expected | Actual | Result |
|---|---|---|---|
| lastmile.py scan | … | gate BLOCKED → REVIEW | PASS / FAIL / NOT RUN (reason) / N/A |
| npm test | … | … | … |
| negative auth: user B reads A's order | 403 | 403 | PASS |

## Coverage gaps
Tools not run, modules not reviewed, journeys not tested, and why.

## Changes made
Files changed, behavioural impact, migrations (none run without approval).

## Remaining risks & rollback
Accepted / unresolved risks with owner decision. Rollback: `git revert <range>` / restore steps.
```
