-- Scanner check prepared when a rule is approved. Null = not used in scans, see skip_reason.
alter table policy_rules
  add column compiled jsonb,
  add column skip_reason text;
