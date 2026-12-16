-- Verification in the configuration after a change: the device's confirmation is not enough. After applying a plan the controller waits for a full
-- inventory and recomputes the plan from the same required state (verify = what and with which parameters); if changes
-- remain, they did not take effect in the configuration.
ALTER TABLE config_plan
  ADD COLUMN verify        jsonb,
  ADD COLUMN verify_status varchar(12) CHECK (verify_status IN ('pending', 'ok', 'failed', 'unverified')),
  ADD COLUMN verify_at     timestamptz,
  ADD COLUMN verify_detail jsonb;
CREATE INDEX config_plan_verify ON config_plan (verify_status) WHERE verify_status = 'pending';
