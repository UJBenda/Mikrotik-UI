DROP INDEX IF EXISTS config_plan_verify;
ALTER TABLE config_plan DROP COLUMN IF EXISTS verify, DROP COLUMN IF EXISTS verify_status,
  DROP COLUMN IF EXISTS verify_at, DROP COLUMN IF EXISTS verify_detail;
