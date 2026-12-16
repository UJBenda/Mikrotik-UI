-- WireGuard between sites (mockup 48): a link between two managed gateways, one or two paths (links), monitoring and failover.
-- paths: [{"net": "10.255.20.0/30", "a": {"wan": "ether1"|null, "mode": "ddns|name|ip|none", "host": "…", "port": 51830},
--         "b": {…}}] – side a = site_a (address .1 in the tunnel network), b = site_b (.2)
CREATE TABLE s2s_link (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    name       varchar(40) NOT NULL,
    slug       varchar(10) NOT NULL CHECK (slug ~ '^[a-z][a-z0-9]{0,9}$'),
    site_a     uuid NOT NULL,
    site_b     uuid NOT NULL CHECK (site_b <> site_a),
    paths      jsonb NOT NULL,
    mtu        integer NOT NULL DEFAULT 1420 CHECK (mtu BETWEEN 1280 AND 1500),
    keepalive  integer NOT NULL DEFAULT 25 CHECK (keepalive BETWEEN 0 AND 120),
    monitor    varchar(8) NOT NULL DEFAULT 'fast' CHECK (monitor IN ('fast', 'standard')),
    probe_s    integer NOT NULL DEFAULT 1 CHECK (probe_s BETWEEN 1 AND 10),
    loss       integer NOT NULL DEFAULT 3 CHECK (loss BETWEEN 1 AND 10),
    back_s     integer NOT NULL DEFAULT 10 CHECK (back_s BETWEEN 0 AND 600),
    enabled    boolean NOT NULL DEFAULT true,
    created_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, slug),
    FOREIGN KEY (site_a, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (site_b, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE s2s_link ENABLE ROW LEVEL SECURITY;
ALTER TABLE s2s_link FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON s2s_link USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON s2s_link TO {app_role};
