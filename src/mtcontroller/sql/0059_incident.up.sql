-- Incidents: device outages merged by topology – one device is the cause (closest to the gateway), the other
-- unreachable ones behind it are consequences. Instead of an alert per device one notification goes per incident.
-- detail = a snapshot for the UI (cause, the port above it, members with their connection, number of clients).
CREATE TABLE incident (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id         uuid NOT NULL,
    root_device_id  uuid NOT NULL,
    cause           varchar(20) NOT NULL CHECK (cause ~ '^[a-z_]+$'),
    severity        alert_severity NOT NULL DEFAULT 'critical',
    title           text NOT NULL,
    message         text NOT NULL,
    resolution      text NOT NULL DEFAULT '',
    detail          jsonb NOT NULL DEFAULT '{}',
    opened_at       timestamptz NOT NULL DEFAULT now(),
    resolved_at     timestamptz,
    acknowledged_by uuid REFERENCES app_user(id),
    acknowledged_at timestamptz,
    notified_open   boolean NOT NULL DEFAULT false,
    notified_close  boolean NOT NULL DEFAULT false,
    notify_attempts integer NOT NULL DEFAULT 0,
    reminded_at     timestamptz,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (root_device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
-- for one cause at most one incident is open
CREATE UNIQUE INDEX incident_open_root ON incident (root_device_id) WHERE resolved_at IS NULL;
CREATE INDEX incident_tenant ON incident (tenant_id, opened_at DESC);

ALTER TABLE incident ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON incident USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON incident TO {app_role};

-- alerts belonging to an incident: role root (cause) / effect (consequence); incident_quiet = its own
-- notification was replaced by the incident notification (when it drops out of the incident and lasts, it is sent separately)
ALTER TABLE alert ADD COLUMN incident_id bigint;
ALTER TABLE alert ADD COLUMN incident_role varchar(6) CHECK (incident_role IN ('root', 'effect'));
ALTER TABLE alert ADD COLUMN incident_quiet boolean NOT NULL DEFAULT false;
ALTER TABLE alert ADD CONSTRAINT alert_incident_fk FOREIGN KEY (incident_id, tenant_id) REFERENCES incident(id, tenant_id) ON DELETE SET NULL (incident_id);
CREATE INDEX alert_incident ON alert (incident_id) WHERE incident_id IS NOT NULL;

-- merge settings per site (incidents.DEFAULTS; a missing key = the default value)
ALTER TABLE site ADD COLUMN incident_conf jsonb NOT NULL DEFAULT '{}';
