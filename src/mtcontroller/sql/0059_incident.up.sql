-- Incidenty: výpadky zařízení sloučené podle topologie – jedno zařízení je příčina (nejblíž k bráně), ostatní
-- nedostupná za ním jsou následky. Místo upozornění za každé zařízení jde jedna notifikace za incident.
-- detail = snímek pro rozhraní (příčina, port nad ní, členové se zapojením, počet klientů).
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
-- pro jednu příčinu je otevřený nejvýš jeden incident
CREATE UNIQUE INDEX incident_open_root ON incident (root_device_id) WHERE resolved_at IS NULL;
CREATE INDEX incident_tenant ON incident (tenant_id, opened_at DESC);

ALTER TABLE incident ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON incident USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON incident TO {app_role};

-- upozornění patřící do incidentu: role root (příčina) / effect (následek); incident_quiet = jeho vlastní
-- notifikaci nahradila notifikace incidentu (když z incidentu vypadne a trvá, pošle se zvlášť)
ALTER TABLE alert ADD COLUMN incident_id bigint;
ALTER TABLE alert ADD COLUMN incident_role varchar(6) CHECK (incident_role IN ('root', 'effect'));
ALTER TABLE alert ADD COLUMN incident_quiet boolean NOT NULL DEFAULT false;
ALTER TABLE alert ADD CONSTRAINT alert_incident_fk FOREIGN KEY (incident_id, tenant_id) REFERENCES incident(id, tenant_id) ON DELETE SET NULL (incident_id);
CREATE INDEX alert_incident ON alert (incident_id) WHERE incident_id IS NOT NULL;

-- nastavení slučování po lokalitách (incidents.DEFAULTS; chybějící klíč = výchozí hodnota)
ALTER TABLE site ADD COLUMN incident_conf jsonb NOT NULL DEFAULT '{}';
