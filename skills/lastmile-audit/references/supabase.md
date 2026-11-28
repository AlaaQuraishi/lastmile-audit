# Supabase / Postgres Row Level Security

**Scanner rules:** LM-SB-001…002, LM-SEC-010

## Review
- The **anon key is public** and ships in every client. Whatever the `anon` and `authenticated` roles can do through PostgREST, any visitor can do. Security lives entirely in **RLS policies** and in function privileges.
- Every table in exposed schemas (`public` by default) must have `ENABLE ROW LEVEL SECURITY` and explicit policies per operation (`select`, `insert`, `update`, `delete`). `USING (true)` / `WITH CHECK (true)` = public. `UPDATE` needs both `USING` and `WITH CHECK` so rows cannot be moved to another owner/tenant.
- Policies reference `auth.uid()` and membership tables; role/tenant data comes from tables the user cannot write, not from user-editable `user_metadata` in the JWT (`raw_user_meta_data` is client-writable).
- `SECURITY DEFINER` functions and views bypass RLS: set `search_path`, check `auth.uid()` inside, and revoke `EXECUTE` from `anon` where not needed. Views should use `security_invoker = true`.
- **Storage** buckets: public flag, and policies on `storage.objects` scoped by path/owner.
- **Edge Functions:** verify JWT (or webhook signature); the `service_role` key lives only in server secrets and never in client code or `NEXT_PUBLIC_`/`VITE_` vars.
- Realtime: channels/broadcast authorization when private data is streamed.

## Prove
With `supabase start` (local), create two users and use their JWTs plus the anon key to attempt cross-user select/insert/update/delete via the REST API or `supabase-js`; also run `supabase db lint` / Security Advisor if available. Verify legitimate access still works.

Docs: https://supabase.com/docs/guides/database/postgres/row-level-security
