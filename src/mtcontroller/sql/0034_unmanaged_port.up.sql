-- Ports behind which there is an unmanaged device that branches (a dumb switch, a foreign link): records and approval.
-- A newly appeared such port raises the unmanaged_switch alert; the first pass over a site only records the baseline.
CREATE TABLE unmanaged_port (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id     uuid NOT NULL,
    device_id   uuid NOT NULL,
    port        varchar(100) NOT NULL,
    clients     integer NOT NULL DEFAULT 0,      -- wired clients behind the port
    shared      boolean NOT NULL DEFAULT false,  -- a managed device is behind the port too
    baseline    boolean NOT NULL DEFAULT false,  -- found in the first pass over the site (not reported)
    approved    boolean NOT NULL DEFAULT false,
    approved_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    approved_at timestamptz,
    note        varchar(200),
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (device_id, port),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX unmanaged_port_site ON unmanaged_port (site_id);
ALTER TABLE unmanaged_port ENABLE ROW LEVEL SECURITY;
ALTER TABLE unmanaged_port FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON unmanaged_port USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON unmanaged_port TO {app_role};

-- when the site first went through the search for unmanaged switches (until then only the baseline is recorded)
ALTER TABLE site ADD COLUMN unmanaged_scanned_at timestamptz;
