alter table findings
  add column tool text,
  add column tool_version text,
  add column evidence_hash text;

alter table scans drop constraint scans_status_check;
alter table scans add constraint scans_status_check check (status in ('queued','running','done','failed'));

-- Append-only record of who scanned what, for authorisation evidence. Written by the backend only.
create table audit_log (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users on delete cascade,
  scan_id uuid references scans on delete set null,
  target text not null,
  ip inet,
  verification text,
  action text not null,
  created_at timestamptz not null default now()
);
alter table audit_log enable row level security;
create policy "own audit" on audit_log for select using (user_id = auth.uid());
