-- 0013: managed mode (F5a). The site intent (networks, management, default access network)
-- is in site_policy (module 'intent'); here are per-device exceptions and the takeover flag.

-- device exceptions: port roles and management address (empty = default from the site intent)
CREATE TABLE device_intent (
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    device_id  uuid NOT NULL,
    ports      jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(ports) = 'object'),
    mgmt       jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(mgmt) = 'object'),
    updated_by uuid REFERENCES app_user(id),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);

ALTER TABLE device_intent ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_intent FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_intent USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON device_intent TO {app_role};

-- password of the backup taken on the device right before the takeover (revert = backup load)
ALTER TYPE secret_kind ADD VALUE IF NOT EXISTS 'takeover_backup';

-- time of the takeover into management (NULL = the device is only monitored)
ALTER TABLE device ADD COLUMN managed_at timestamptz;
