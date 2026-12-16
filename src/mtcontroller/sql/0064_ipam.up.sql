-- IPAM (mockup 40): address records in the controller. Subnets only for the records (site) and the customer plan
-- (site_id NULL = a supernet from which subnets are allocated to sites), reserved addresses (range + note).
-- None of this is written to devices; a DHCP reservation still goes via a plan of the dhcp module.
CREATE TABLE ipam_subnet (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid,
    cidr       cidr NOT NULL CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 8 AND 30),
    name       varchar(60) NOT NULL DEFAULT '',
    vlan_id    integer CHECK (vlan_id BETWEEN 1 AND 4094),
    note       varchar(200) NOT NULL DEFAULT '',
    created_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ipam_subnet_uniq ON ipam_subnet (tenant_id, coalesce(site_id, '00000000-0000-0000-0000-000000000000'::uuid), cidr);
ALTER TABLE ipam_subnet ENABLE ROW LEVEL SECURITY;
ALTER TABLE ipam_subnet FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ipam_subnet USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON ipam_subnet TO {app_role};

CREATE TABLE ipam_reserve (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid NOT NULL,
    ip_from    inet NOT NULL CHECK (family(ip_from) = 4 AND masklen(ip_from) = 32),
    ip_to      inet NOT NULL CHECK (family(ip_to) = 4 AND masklen(ip_to) = 32),
    note       varchar(200) NOT NULL DEFAULT '',
    until      date,
    created_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (ip_to >= ip_from AND ip_to - ip_from < 256),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ipam_reserve_site ON ipam_reserve (site_id, ip_from);
ALTER TABLE ipam_reserve ENABLE ROW LEVEL SECURITY;
ALTER TABLE ipam_reserve FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ipam_reserve USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON ipam_reserve TO {app_role};
