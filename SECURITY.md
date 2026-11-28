# Security Policy

## Supported versions

| Version | Status | Security fixes |
|---|---|---|
| 0.2.x | Public Beta | ✅ |
| < 0.2 | Prototype | ❌ |

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/AlaaQuraishi/lastmile-audit/security/advisories/new)
(Security tab → *Report a vulnerability*). Do not open public issues, pull requests or discussions about unfixed vulnerabilities.

Include the version, the OS and Python version, the command or agent prompt you used, and a minimal reproduction. **Never send real secrets**: use synthetic values.

You can expect an acknowledgement within 7 days and a fix or mitigation plan within 30 days for confirmed issues. Reporters are credited in the changelog unless they prefer otherwise.

## What counts as a vulnerability here

LastMile Audit reads untrusted repositories, so we treat these as security bugs:

- a secret value (or a recoverable part of one) written to `findings.json`, SARIF, raw tool reports, logs or stdout;
- the scanner executing, importing or evaluating code from the scanned project;
- the scanner contacting the network without `--allow-network`;
- the scanner writing outside its output directory, or modifying project files;
- installer scripts writing outside the documented skill directories;
- skill instructions that lead an agent to deploy, push, rotate credentials or modify production without explicit owner approval;
- prompt-injection content in a scanned repository that reliably overrides the skill's ground rules.

Missed detections (false negatives) and noisy rules (false positives) are normal bugs: please open a regular issue with a synthetic snippet.

## Design guarantees (tested in `tests/`)

- Zero third-party dependencies; Python standard library only.
- Secret values are redacted centrally before any output is written.
- Audit (`scan` / `verify`) leaves project files byte-identical; results go to `.lastmile/` (self-ignored) or `--out`.
- External network scanners run only with `--allow-network`.
