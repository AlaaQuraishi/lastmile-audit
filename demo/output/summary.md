# LastMile demo: before vs after

| | critical | high | medium | low | gate |
|---|---|---|---|---|---|
| Before | 6 | 22 | 6 | 1 | BLOCKED |
| After fix branch | 4 | 1 | 4 | 1 | BLOCKED |

Verify: **26 fixed**, 10 still open, 0 new.
Regression tests written by the agent: tests 21, pass 21, fail 0.

What remains open after the code fix, and why:
- `LM-SEC-003` critical at `git-history:<commit>:.env`: Stripe live secret/restricted key. owner must revoke/rotate: a deleted secret stays valid and stays in git history.
- `LM-SEC-010` critical at `git-history:<commit>:.env`: Supabase service_role key (bypasses Row Level Security). owner must revoke/rotate: a deleted secret stays valid and stays in git history.
- `LM-SEC-001` critical at `git-history:<commit>:server/key.pem`: Private key committed. owner must revoke/rotate: a deleted secret stays valid and stays in git history.
- `LM-SEC-005` critical at `git-history:<commit>:src/config.js`: Anthropic API key. owner must revoke/rotate: a deleted secret stays valid and stays in git history.
- `LM-SEC-004` high at `git-history:<commit>:.env`: Stripe test secret key. owner must revoke/rotate: a deleted secret stays valid and stays in git history.
- `LM-FB-008` medium at `firestore.rules`: Public read rule: confirm the data is meant to be public. documented, not fixed in this run (medium/low).
- `LM-INJ-005` medium at `server/app.js`: Server fetches a URL supplied by the user (SSRF). documented, not fixed in this run (medium/low).
- `LM-INJ-002` medium at `src/components/Chat.jsx`: Raw HTML injection sink. documented, not fixed in this run (medium/low).
- `LM-SB-003` medium at `supabase/migrations/001_init.sql`: Public read policy (SELECT USING true): confirm the table holds only public data. documented, not fixed in this run (medium/low).
- `LM-SUP-001` low at `package.json`: No lockfile: dependency versions are not pinned. documented, not fixed in this run (medium/low).

Reproduce: `python3 demo/run_demo.py`. Full outputs: `before.txt`, `after.txt`.
