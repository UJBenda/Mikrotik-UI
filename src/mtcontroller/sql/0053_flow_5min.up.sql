-- Provoz po 5 minutách: jen klient × objem (bez protistrany a služby – ty zůstávají v hodinových součtech).
-- Z toho je graf provozu lokality a klienta v jemném čase a výběr úseku. Drží se 2 dny (flow.FIVE_KEEP_HOURS).
CREATE TABLE flow_5min (
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid NOT NULL,
    device_id  uuid NOT NULL,
    at         timestamptz NOT NULL,           -- začátek pětiminutovky
    client     inet NOT NULL,
    bytes_up   bigint NOT NULL DEFAULT 0,
    bytes_down bigint NOT NULL DEFAULT 0,
    flows      integer NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, at, client),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX flow_5min_site ON flow_5min (site_id, at);
CREATE INDEX flow_5min_at ON flow_5min (at);
ALTER TABLE flow_5min ENABLE ROW LEVEL SECURITY;
ALTER TABLE flow_5min FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON flow_5min USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON flow_5min TO {app_role};
