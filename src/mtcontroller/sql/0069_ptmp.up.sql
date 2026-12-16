-- Point-to-multipoint wireless link (mockup 50): the radio mode chosen by the admin and the known transmitter clients.
-- ref: 'ext:<uuid>' = a foreign device (ext_device), 'dev:<uuid>:<interface>' = a radio of a managed MikroTik.
CREATE TABLE wradio (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid NOT NULL,
    ref        varchar(80) NOT NULL CHECK (ref ~ '^(ext:[0-9a-f-]{36}|dev:[0-9a-f-]{36}:[A-Za-z0-9._-]{1,40})$'),
    role       varchar(10) NOT NULL DEFAULT 'auto' CHECK (role IN ('auto', 'ptp', 'ptmp_ap', 'ptmp_sta', 'wifi')),
    -- for a PtMP client: its AP (the transmitter ref)
    ap_ref     varchar(80) CHECK (ap_ref ~ '^(ext:[0-9a-f-]{36}|dev:[0-9a-f-]{36}:[A-Za-z0-9._-]{1,40})$'),
    lost_min   integer NOT NULL DEFAULT 5 CHECK (lost_min BETWEEN 1 AND 1440),
    updated_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, ref),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE wradio ENABLE ROW LEVEL SECURITY;
ALTER TABLE wradio FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON wradio USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON wradio TO {app_role};

-- transmitter clients: seen in the registration (last_seen) or assigned manually (manual)
CREATE TABLE wstation (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid NOT NULL,
    ap_ref     varchar(80) NOT NULL,
    sta_mac    varchar(17) NOT NULL CHECK (sta_mac ~ '^[0-9A-F]{2}(:[0-9A-F]{2}){5}$'),
    sta_ref    varchar(80),
    name       varchar(100) NOT NULL DEFAULT '',
    manual     boolean NOT NULL DEFAULT false,
    last_seen  timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, ap_ref, sta_mac),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE wstation ENABLE ROW LEVEL SECURITY;
ALTER TABLE wstation FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON wstation USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON wstation TO {app_role};
