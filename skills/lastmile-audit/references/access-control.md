# Access control & identity

**Scanner rules:** LM-AC-001…007

## Review
- Build a permission matrix: role × resource × action (read / create / update / delete / admin). Include anonymous, user A, user B, admin, disabled/banned user and, for multi-tenant apps, tenant A vs tenant B.
- Every sensitive server route, API handler, server action, Cloud/Edge Function and RPC must verify the session or token **on the server** (signature, expiry, audience), then the role, then **ownership/tenant of the specific object**. Hidden buttons, client route guards and middleware that only redirects are UI, not protection.
- Identity comes from the verified token, never from `req.body.userId`, `role`, `tenantId`, `ownerId`, `isAdmin`. Reject unknown fields on writes (mass assignment).
- Admin SDKs / service-role clients bypass rules: every code path that uses them needs its own authorization check.
- Sessions: expiry, logout/revocation, password-reset token lifetime, CSRF protection when using cookies, `SameSite`/`HttpOnly`/`Secure`. CORS is not authentication; never combine wildcard/reflected origins with credentials.
- Look for forgotten surfaces: old `/admin`, `/debug`, `/seed`, `/test` routes, GraphQL introspection, Next.js server actions without checks, exported Firebase functions that are no longer used.
- Errors: 401 vs 403 used correctly; no stack traces, SQL or internal IDs leaked.

## Prove
Integration tests with synthetic accounts: user B cannot read/update/delete user A's object (IDOR), a normal user cannot call admin endpoints or change their own role, an anonymous request is rejected, and the legitimate request still succeeds.

## Fix patterns
Central `requireUser` / `requireRole` middleware; object-level check `resource.ownerId === user.id` (or membership lookup) in the data layer; field allowlists (zod/joi/pydantic `.strict()`); `jwt.verify` with pinned algorithms; Firebase `verifyIdToken`; deny by default.
