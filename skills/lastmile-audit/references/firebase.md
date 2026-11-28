# Firebase & multi-tenant isolation

**Scanner rules:** LM-FB-001…007 (plus LM-SEC-011 for web API keys)

## Review
- Discover Firebase projects (`.firebaserc`), Auth providers, Firestore/RTDB/Storage rules, Cloud Functions, App Check and all Admin SDK usage. Work only in the **Emulator Suite** or a separate test project; never deploy rules to production.
- Rules: default deny; separate `read` (`get`/`list`) and `create`/`update`/`delete`; ownership and tenant-membership conditions; field validation with `request.resource.data` and `diff().affectedKeys().hasOnly([...])`; immutable `tenantId`, `role`, `ownerId`, `createdAt`. **Overlapping `allow` statements OR together**, so one permissive match (e.g. `/{document=**}`) opens everything. **Rules are not filters**: queries must include the same constraints the rule checks.
- Test-mode rules (`request.time < timestamp.date(...)`) and `if request.auth != null` on writes are launch blockers.
- Clients must not write membership, role, subscription, activation, demo flags, payment data or counters. Use Functions with checks or tight rules.
- Cloud Functions: `onCall` must check `request.auth` and then role/tenant membership; `onRequest` must verify ID tokens (or webhook signatures). Admin SDK bypasses Rules. Custom claims: who can set them, and are they refreshed?
- App Check reduces abuse but does not replace Auth or Rules.
- Storage: path-based ownership, content-type/size limits, no public buckets with private data, share links that expire.
- FCM: who can send to which tokens/topics; tokens isolated per user/tenant.
- Demo vs production: demo accounts are isolated with synthetic data and cannot be promoted to real tenants. An authorized tester inside a real organization is not a demo visitor.
- Sync and queues: transactions/deduplication, event IDs, bounded retries, loop protection, source verification, handling of stale events. Review backups and rollback before data migrations.

## Prove
`@firebase/rules-unit-testing` with `assertSucceeds` / `assertFails` against an isolated emulator project. Create tenants A/B and every role (admin, staff, member, parent, demo visitor, unauthenticated), then test query/get/create/update/delete per collection against the permission matrix, including attempts to change your own role, move a document to another tenant, or escalate demo to real.

Docs: https://firebase.google.com/docs/rules/unit-tests · https://firebase.google.com/docs/firestore/security/insecure-rules
