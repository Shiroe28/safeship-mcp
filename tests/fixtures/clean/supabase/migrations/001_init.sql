-- create table public.commented_out (id int);
create table public.profiles (
  id uuid primary key references auth.users,
  email text
);
alter table public.profiles enable row level security;

create policy "public read" on public.profiles for select using (true);
create policy "own row" on public.profiles for update
  using (auth.uid() = id) with check (auth.uid() = id);

create table private.audit_log (id bigint primary key);
