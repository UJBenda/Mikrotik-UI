-- PostgreSQL cannot remove the value 'takeover_backup' from the secret_kind enum; we delete the secrets
DELETE FROM device_secret WHERE kind::text = 'takeover_backup';
ALTER TABLE device DROP COLUMN managed_at;
DROP TABLE device_intent;
