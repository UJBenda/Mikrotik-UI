-- Hourly averages of device load (CPU, memory): the basis for the "usual state" of a device at a given hour
-- and reporting deviations from it. One row per device and hour; last_at = age of the last counted sample.
CREATE TABLE device_hourly (
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    device_id uuid NOT NULL,
    hour      timestamptz NOT NULL,
    cpu_sum   integer NOT NULL DEFAULT 0,
    cpu_max   smallint NOT NULL DEFAULT 0,
    mem_sum   integer NOT NULL DEFAULT 0,
    samples   integer NOT NULL DEFAULT 0 CHECK (samples >= 0),
    last_at   timestamptz NOT NULL,
    PRIMARY KEY (device_id, hour),
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX device_hourly_hour ON device_hourly (hour);

ALTER TABLE device_hourly ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_hourly FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_hourly USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON device_hourly TO {app_role};
