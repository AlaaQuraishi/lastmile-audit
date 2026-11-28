# Secrets & supply chain

**Scanner rules:** LM-SEC-001…014, LM-SUP-001 (plus external: gitleaks, osv-scanner, npm audit)

## Review
- Scope: tracked and untracked files, `.env*`, CI configs, Dockerfiles, mobile configs (`google-services.json`, `Info.plist`, `local.properties`), build output (`dist/`, `.next/`, APK/IPA, source maps) and **git history**. A key deleted in a later commit is still leaked.
- Classify: **real secrets** (service-account JSON, private keys, Stripe `sk_`/`rk_`, LLM provider keys, DB URLs/passwords, Supabase `service_role`, webhook secrets, SMTP/SMS tokens) vs **public client identifiers** (Firebase web config `AIza…` key, Supabase anon key, Stripe `pk_`). Public identifiers are not leaks, but rely on Rules/RLS/App Check and key restrictions; say so explicitly instead of raising a false alarm.
- Public env prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`) are inlined into the browser bundle. Any secret with such a prefix is exposed in the shipped app.
- Mobile apps: anything compiled into the APK/IPA is extractable. LLM/payment keys never belong in Flutter/React Native code.
- Dependencies: lockfile committed, no abandoned/typosquatted packages, known-vulnerable versions (osv-scanner / `npm audit` with approval), install scripts from unknown packages, GitHub Actions pinned and with least-privilege `permissions:`.

## Fix patterns
Move secrets to server env / secret manager; rename public-prefixed secrets and proxy calls through the backend; `.gitignore` + `.env.example` with placeholders; `git rm --cached`. **Ask the owner to revoke/rotate**. Provide the exact console location (Stripe Dashboard → API keys, Google Cloud IAM → service accounts, Supabase → Settings → API, OpenAI/Anthropic console). Do not rewrite git history or force-push without approval; recommend it as an owner decision after rotation. Never auto-upgrade major versions.
