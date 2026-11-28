create table public.orders (id uuid primary key, user_id uuid, total numeric, status text);
create table public.profiles (id uuid primary key, role text);
alter table public.profiles enable row level security;
create policy "anyone" on public.profiles for select using (true);
create policy "anyone can edit" on public.profiles for update using (true) with check (true);
