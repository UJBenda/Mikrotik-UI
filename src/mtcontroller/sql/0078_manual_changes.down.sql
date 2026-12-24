ALTER TABLE device_backup DROP COLUMN pinned_until;
DROP INDEX config_change_open;
ALTER TABLE config_change
    DROP CONSTRAINT config_change_decided,
    DROP COLUMN detail, DROP COLUMN note, DROP COLUMN decided_by, DROP COLUMN decided_at, DROP COLUMN decision,
    DROP COLUMN backup_after, DROP COLUMN backup_before;
