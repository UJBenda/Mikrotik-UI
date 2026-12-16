-- Device backups: a new version only when the configuration changed (identical versions are pruned and the
-- device only records "no change since"). Turned on for all customers – the operator asked for it as the default.
ALTER TABLE device_backup_policy ALTER COLUMN only_changes SET DEFAULT true;
UPDATE device_backup_policy SET only_changes = true WHERE NOT only_changes;
