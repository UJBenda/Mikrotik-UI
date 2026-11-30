-- Historie změn konfigurace provedených mimo plány controlleru: z /system/history zařízení (kdo, kdy, co).
-- source: outside = člověk přímo na zařízení (WinBox, SSH…), api = servisní účet controlleru mimo plán.
-- Změny z plánů se neukládají podruhé – čtou se z config_plan.
CREATE TABLE config_change (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    device_id uuid NOT NULL,
    at        timestamptz NOT NULL,
    source    varchar(10) NOT NULL CHECK (source IN ('outside', 'api')),
    actor     varchar(80) NOT NULL,
    origin    varchar(120) NOT NULL DEFAULT '',
    summary   varchar(500) NOT NULL,
    commands  jsonb NOT NULL DEFAULT '[]',     -- [{op: "+" | "-" | " ", text}] – hodnoty hesel a klíčů nahrazené ***
    n         integer NOT NULL DEFAULT 1,
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX config_change_dev_at ON config_change (device_id, at DESC);
ALTER TABLE config_change ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_change FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON config_change USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, DELETE ON config_change TO {app_role};
