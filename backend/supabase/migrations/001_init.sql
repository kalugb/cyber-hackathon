create table scans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  url text,
  repo text,
  domain text,
  status text not null default 'running' check (status in ('running','done','failed')),
  score int,
  error text,
  explain_error text,
  consent_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table findings (
  id uuid primary key default gen_random_uuid(),
  scan_id uuid not null references scans on delete cascade,
  rule_id text not null,
  source text not null check (source in ('url','repo')),
  status text not null check (status in ('pass','fail')),
  severity text not null,
  weight int not null,
  evidence jsonb not null default '[]',
  explanation jsonb
);

create table fixes (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references findings on delete cascade,
  edits jsonb not null,
  diff text not null,
  pr_url text,
  created_at timestamptz not null default now()
);

create index on scans (user_id, created_at desc);
create index on findings (scan_id);

-- Users read only their own rows; the backend writes with the service key (bypasses RLS).
alter table scans enable row level security;
alter table findings enable row level security;
alter table fixes enable row level security;

create policy "own scans" on scans for select using (user_id = auth.uid());
create policy "own findings" on findings for select using (exists (select 1 from scans s where s.id = scan_id and s.user_id = auth.uid()));
create policy "own fixes" on fixes for select using (exists (select 1 from findings f join scans s on s.id = f.scan_id where f.id = finding_id and s.user_id = auth.uid()));
