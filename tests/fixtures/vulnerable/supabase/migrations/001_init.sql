create table public.profiles (
  id uuid primary key,
  email text not null
);

create table if not exists notes (
  id bigint generated always as identity primary key,
  body text
);
alter table notes enable row level security;

create policy "anyone can write notes" on notes
  for insert to anon
  with check (true);
