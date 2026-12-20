-- Personal RouterOS accounts of controller users (rosaccounts.py): a named login for WinBox and for the emergency,
-- so that the change history of a device says who did it instead of "admin".

-- The account of a controller user: one name everywhere. Like app_user it is not tenant data.
CREATE TABLE ros_account (
    user_id    uuid PRIMARY KEY REFERENCES app_user(id) ON DELETE CASCADE,
    name       varchar(32) NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9._-]{2,31}$'),
    enabled    boolean NOT NULL DEFAULT true,
    scope      varchar(10) NOT NULL DEFAULT 'all' CHECK (scope IN ('all', 'selected')),
    updated_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE, DELETE ON ros_account TO {app_role};

-- The account in one tenant: its password (sealed, another one for every tenant) and whether the tenant is selected
-- (scope 'selected'). rev grows with every new password – the devices are compared against it.
CREATE TABLE ros_account_tenant (
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    selected    boolean NOT NULL DEFAULT false,
    wrapped_key bytea,
    ciphertext  bytea,
    key_version integer NOT NULL DEFAULT 1,
    rev         integer NOT NULL DEFAULT 0,
    custom      boolean NOT NULL DEFAULT false,
    shown_at    timestamptz,
    rotated_at  timestamptz,
    PRIMARY KEY (tenant_id, user_id)
);
ALTER TABLE ros_account_tenant ENABLE ROW LEVEL SECURITY;
ALTER TABLE ros_account_tenant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ros_account_tenant USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON ros_account_tenant TO {app_role};

-- What the controller put on a device: {account name: {"u": user id, "g": group, "r": password rev}}.
CREATE TABLE ros_account_device (
    device_id  uuid PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    state      jsonb NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE ros_account_device ENABLE ROW LEVEL SECURITY;
ALTER TABLE ros_account_device FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ros_account_device USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON ros_account_device TO {app_role};

-- Monitored devices are not changed by the controller; the accounts are the one exception that can be allowed:
-- globally (system_setting 'ros_accounts') and per site (NULL = as the global setting says).
ALTER TABLE site ADD COLUMN ros_accounts boolean;
