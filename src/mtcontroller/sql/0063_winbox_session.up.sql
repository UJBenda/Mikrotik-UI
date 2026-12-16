-- WinBox through the controller (revision 12/2026): temporary sessions on request. A temporary user is created on the device,
-- the controller opens a port that accepts connections only from the requester's address and forwards them to the device's WinBox.
-- The password is sealed (SecretBox, context bound to the session) and deleted after the session ends.
CREATE TABLE winbox_session (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id      uuid,
    device_id    uuid NOT NULL,
    user_id      uuid REFERENCES app_user(id) ON DELETE SET NULL,
    username     varchar(40) NOT NULL CHECK (username ~ '^mtc-wbx-[a-z0-9]{1,12}-[0-9a-f]{4}$'),
    grp          varchar(10) NOT NULL CHECK (grp IN ('full', 'read')),
    port         integer NOT NULL CHECK (port BETWEEN 1024 AND 65535),
    allow_ip     inet NOT NULL,
    connect_host varchar(200) NOT NULL,
    reason       varchar(200),
    status       varchar(10) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closing', 'closed')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    max_until    timestamptz NOT NULL,
    last_active  timestamptz,
    closed_at    timestamptz,
    close_reason varchar(20),
    wrapped_key  bytea,
    ciphertext   bytea,
    key_version  integer,
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
-- one port = one running session (across customers – the port exists only once on the controller)
CREATE UNIQUE INDEX winbox_session_port ON winbox_session (port) WHERE status IN ('open', 'closing');
CREATE INDEX winbox_session_device ON winbox_session (device_id, created_at DESC);
ALTER TABLE winbox_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE winbox_session FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON winbox_session USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON winbox_session TO {app_role};
