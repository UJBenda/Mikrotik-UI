-- Manual changes (made on the device outside the controller) become records to decide: who decided what, when and
-- with which note, and the backups from before and after the change. The decision is written once and stays.
-- decision: accepted = taken into the intent, reverted = returned by a reconcile plan, mixed = part of each,
--           ack = only acknowledged (outside the managed part or on a monitored device),
--           own = written by the system: the change falls into the time of the controller's own command on the device
--                 (a script run by the check-in is in the device history under the owner of its scheduler).
ALTER TABLE config_change
    ADD COLUMN backup_before bigint REFERENCES device_backup(id) ON DELETE SET NULL,
    ADD COLUMN backup_after  bigint REFERENCES device_backup(id) ON DELETE SET NULL,
    ADD COLUMN decision      varchar(10) CHECK (decision IN ('accepted', 'reverted', 'mixed', 'ack', 'own')),
    ADD COLUMN decided_at    timestamptz,
    ADD COLUMN decided_by    uuid REFERENCES app_user(id) ON DELETE SET NULL,
    ADD COLUMN note          varchar(500) NOT NULL DEFAULT '',
    ADD COLUMN detail        jsonb,          -- {accepted: [...], reverted: [...], plan_id} | {command_id, kind} | {plan_id}
    ADD CONSTRAINT config_change_decided CHECK ((decision IS NULL) = (decided_at IS NULL));
CREATE INDEX config_change_open ON config_change (tenant_id, at DESC) WHERE source = 'outside' AND decision IS NULL;
GRANT UPDATE (backup_before, backup_after, decision, decided_at, decided_by, note, detail) ON config_change TO {app_role};

-- A backup a manual-change record points to is kept for the whole life of the record, whatever the retention says.
ALTER TABLE device_backup ADD COLUMN pinned_until timestamptz;
GRANT UPDATE (pinned_until) ON device_backup TO {app_role};
