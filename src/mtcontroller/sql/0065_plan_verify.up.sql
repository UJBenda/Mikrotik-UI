-- Kontrola v konfiguraci po změně: potvrzení od zařízení nestačí. Po aplikaci plánu controller počká na plnou
-- inventuru a znovu spočítá plán ze stejného požadovaného stavu (verify = co a s jakými parametry); zbývají-li
-- změny, v konfiguraci se neprojevily.
ALTER TABLE config_plan
  ADD COLUMN verify        jsonb,
  ADD COLUMN verify_status varchar(12) CHECK (verify_status IN ('pending', 'ok', 'failed', 'unverified')),
  ADD COLUMN verify_at     timestamptz,
  ADD COLUMN verify_detail jsonb;
CREATE INDEX config_plan_verify ON config_plan (verify_status) WHERE verify_status = 'pending';
