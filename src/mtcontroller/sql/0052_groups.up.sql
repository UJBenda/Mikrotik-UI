-- Groups (tags) for devices and clients: marking for search, filtering and watching. It configures nothing by itself.
-- site_id NULL = a group of the whole customer (all sites), otherwise only for the given site.
-- watch = watch the availability of clients in the group (an alert when a client stops responding).
CREATE TABLE grp (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid,
    name       varchar(40) NOT NULL CHECK (length(btrim(name)) > 0),
    color      varchar(10) NOT NULL DEFAULT 'blue' CHECK (color IN ('blue', 'orange', 'green', 'purple', 'red', 'gray')),
    watch      boolean NOT NULL DEFAULT false,
    created_by uuid REFERENCES app_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
-- the name is unique within the customer, or the site (case-insensitive)
CREATE UNIQUE INDEX grp_name ON grp (tenant_id, coalesce(site_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name));

-- members: a device (ref = device id) or a client (ref = MAC)
CREATE TABLE grp_member (
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    grp_id    uuid NOT NULL,
    kind      varchar(6) NOT NULL CHECK (kind IN ('device', 'client')),
    ref       varchar(40) NOT NULL,
    added_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (grp_id, kind, ref),
    FOREIGN KEY (grp_id, tenant_id) REFERENCES grp(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX grp_member_ref ON grp_member (tenant_id, kind, ref);

ALTER TABLE grp ENABLE ROW LEVEL SECURITY;
ALTER TABLE grp FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON grp USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
ALTER TABLE grp_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE grp_member FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON grp_member USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON grp, grp_member TO {app_role};
