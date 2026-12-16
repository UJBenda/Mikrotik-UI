-- One-step adoption: state of the automatic chain after approval (provisioning → inventory →
-- Wi-Fi package → takeover into management → Wi-Fi). A column of the device table – RLS applies as before.
ALTER TABLE device ADD COLUMN adopt_flow jsonb;
CREATE INDEX device_adopt_flow_active ON device ((adopt_flow->>'step'))
    WHERE adopt_flow IS NOT NULL AND adopt_flow->>'step' NOT IN ('done', 'failed', 'needs_confirm');
