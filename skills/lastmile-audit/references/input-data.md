# Input handling, injection & platform config

**Scanner rules:** LM-INJ-001…006, LM-CFG-001…003

## Review
- Inventory entry points: HTTP bodies/queries/params/headers, forms, file uploads, URLs, webhooks, message queues, deep links, local storage, and data read back from the DB or from an LLM.
- Server-side schema validation (type, length, range, enum, size) on every write; reject unknown fields.
- **SQL:** parameterized queries / ORM bindings only; allowlist dynamic column/sort names; least-privilege DB user. Watch `$queryRawUnsafe`, `knex.raw`, `sequelize.query`, f-strings in `execute()`.
- **NoSQL:** reject objects where scalars are expected (`{"$gt": ""}`); build filters explicitly.
- **XSS:** context-aware encoding; avoid `dangerouslySetInnerHTML` / `v-html` / `innerHTML`; sanitize with a vetted library when HTML is required (including Markdown rendered from LLM output); CSP where compatible.
- **Uploads:** type/size limits, server-generated names, storage outside web root or private buckets, authorization on read.
- **SSRF:** user-supplied URLs need scheme/host allowlists and private-IP blocking (including redirects).
- **Command/code execution & path traversal:** no `eval`/shell with user data; resolve paths against a fixed base.
- Rate limiting and resource limits; error messages without stack traces or secrets; logs without passwords, tokens or unnecessary personal data.
- Platform: TLS verification on, debug off in release builds, HTTPS-only (Android cleartext, iOS ATS), security headers (HSTS, X-Content-Type-Options, frame-ancestors).

## Prove
Non-destructive injection and validation tests against a temporary local database only; verify data is unchanged and legitimate input still works.
