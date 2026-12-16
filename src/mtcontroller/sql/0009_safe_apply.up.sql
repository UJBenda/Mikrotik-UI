-- 0009: safe application of changes (commit-confirm, the counterpart of UniFi SafeOps).
-- A plan with revert_script is applied on the device with automatic revert: when the
-- controller does not confirm it within confirm_minutes (the device does not report), the device runs the revert.

ALTER TYPE plan_status ADD VALUE IF NOT EXISTS 'confirming';
ALTER TYPE plan_status ADD VALUE IF NOT EXISTS 'rolled_back';

ALTER TABLE config_plan
  ADD COLUMN revert_script    text,
  ADD COLUMN confirm_minutes  integer CHECK (confirm_minutes BETWEEN 2 AND 30),
  ADD COLUMN confirm_deadline timestamptz,
  ADD COLUMN confirmed_at     timestamptz;
