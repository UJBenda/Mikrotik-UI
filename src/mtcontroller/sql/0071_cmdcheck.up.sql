-- Checking plan commands against the device console dictionary (cmdcheck.py).
-- Dictionary = results of /console/inspect request=child for the paths the plans used; per device and RouterOS
-- version (packages differ between devices). The check result is stored at the plan.
CREATE TABLE console_dict (
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    device_id  uuid NOT NULL,
    version    varchar(50) NOT NULL,
    path       varchar(300) NOT NULL,
    kids       jsonb NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, version, path),
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE console_dict ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_dict FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON console_dict USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON console_dict TO {app_role};

ALTER TABLE config_plan ADD COLUMN cmd_check jsonb;
