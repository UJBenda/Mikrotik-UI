-- Muting alerts for a time (alertmute.py): a rule, not a flag on the alert – it applies also to an alert that
-- closes and reopens in the meantime (a flapping port). device_id NULL = all devices, subject NULL = all subjects.
CREATE TABLE alert_mute (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    device_id  uuid,
    kind       varchar(50) NOT NULL CHECK (kind ~ '^[a-z_]+$'),
    subject    varchar(200),
    until      timestamptz NOT NULL,
    created_by uuid REFERENCES app_user(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX alert_mute_lookup ON alert_mute (tenant_id, kind, until);

ALTER TABLE alert_mute ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_mute FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON alert_mute USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON alert_mute TO {app_role};
