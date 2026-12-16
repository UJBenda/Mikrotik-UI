-- 0020: PoE watchdog in the port profile (profile edits) and Wi-Fi networks seen by the AP scan
-- (detection of spoofed APs – a foreign BSSID broadcasts our SSID – and neighbouring networks).

ALTER TABLE port_profile ADD COLUMN poe_watchdog boolean;
ALTER TABLE port_profile ADD COLUMN poe_watchdog_timeout integer CHECK (poe_watchdog_timeout BETWEEN 10 AND 3600);
GRANT UPDATE ON port_profile TO {app_role};

CREATE TABLE wifi_bss (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id     uuid NOT NULL,
    bssid       varchar(17) NOT NULL CHECK (bssid ~ '^[0-9A-F]{2}(:[0-9A-F]{2}){5}$'),
    ssid        varchar(64) NOT NULL DEFAULT '',
    frequency   integer,
    signal      smallint,
    security    varchar(80) NOT NULL DEFAULT '',
    -- own = our AP, rogue = a foreign BSSID with our SSID, neighbor = a foreign network
    kind        varchar(10) NOT NULL CHECK (kind IN ('own', 'rogue', 'neighbor')),
    seen_by     uuid,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    -- the admin can mark a foreign BSSID as known (a neighbour, an own device outside management)
    acknowledged boolean NOT NULL DEFAULT false,
    UNIQUE (site_id, bssid),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX wifi_bss_site_kind ON wifi_bss (site_id, kind, last_seen);

ALTER TABLE wifi_bss ENABLE ROW LEVEL SECURITY;
ALTER TABLE wifi_bss FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON wifi_bss USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON wifi_bss TO {app_role};
