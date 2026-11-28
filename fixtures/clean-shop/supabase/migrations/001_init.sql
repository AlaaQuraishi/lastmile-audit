create table public.orders (id uuid primary key, user_id uuid references auth.users, total numeric, status text);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select using (auth.uid() = user_id);
