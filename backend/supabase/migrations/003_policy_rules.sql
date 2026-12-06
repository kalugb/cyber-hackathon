-- Rules extracted from a user's policy PDF by rules-extractor. Pending until the user approves or rejects them.
create table policy_rules (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  rule_id text not null,
  title text not null,
  source_doc text not null,
  source_page int not null,
  source_quote text not null,
  check_type text not null check (check_type in ('automated','manual')),
  check_text text not null,
  severity text not null check (severity in ('high','medium','low')),
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now(),
  unique (user_id, rule_id)
);
alter table policy_rules enable row level security;
create policy "own policy rules" on policy_rules for select using (user_id = auth.uid());
