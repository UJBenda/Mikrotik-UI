-- History of configuration changes made outside controller plans: from the device's /system/history (who, when, what).
-- source: outside = a human directly on the device (WinBox, SSH…), api = the controller service account outside a plan.
-- Changes from plans are not stored twice – they are read from config_plan.
CREATE TABLE config_change (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    device_id uuid NOT NULL,
    at        timestamptz NOT NULL,
    source    varchar(10) NOT NULL CHECK (source IN ('outside', 'api')),
    actor     varchar(80) NOT NULL,
    origin    varchar(120) NOT NULL DEFAULT '',
    summary   varchar(500) NOT NULL,
    commands  jsonb NOT NULL DEFAULT '[]',     -- [{op: "+" | "-" | " ", text}] – values of passwords and keys replaced by ***
    n         integer NOT NULL DEFAULT 1,
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX config_change_dev_at ON config_change (device_id, at DESC);
ALTER TABLE config_change ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_change FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON config_change USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, DELETE ON config_change TO {app_role};
