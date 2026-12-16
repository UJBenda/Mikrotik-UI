-- Wireless links between two managed devices (PtP/PtMP) and their measurements every ~5 minutes:
-- signal of both sides, link rate, CCQ, noise and active measurement of loss and latency by a ping over the link.
CREATE TABLE wlink (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid NOT NULL,
    kind       varchar(16) NOT NULL,            -- wifi | wireless (driver of side A)
    a_device   uuid NOT NULL,                   -- strana A = AP/bridge
    a_iface    varchar(100) NOT NULL,
    a_mac      varchar(17) NOT NULL,
    b_device   uuid NOT NULL,                   -- strana B = klient (station)
    b_iface    varchar(100) NOT NULL,
    b_mac      varchar(17) NOT NULL,
    ping_ip    inet,                            -- address of side B, to which A measures loss
    muted      boolean NOT NULL DEFAULT false,  -- do not report alerts (a known weak link)
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    sampled_at timestamptz,
    UNIQUE (id, tenant_id),
    UNIQUE (a_device, a_iface, b_device, b_iface),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (a_device, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (b_device, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX wlink_site ON wlink (site_id);

CREATE TABLE wlink_sample (
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    link_id   uuid NOT NULL,
    at        timestamptz NOT NULL DEFAULT now(),
    up        boolean NOT NULL,
    signal_a  smallint,      -- dBm, how A hears side B
    signal_b  smallint,
    snr_a     smallint,
    snr_b     smallint,
    rate_ab   bigint,        -- bit/s, negotiated rate A → B
    rate_ba   bigint,
    ccq_a     smallint,      -- % (only the old wireless driver)
    ccq_b     smallint,
    noise     smallint,      -- dBm, noise on side A's channel (if the driver gives it)
    loss      real,          -- % of lost pings A → B
    rtt_avg   real,          -- ms
    rtt_min   real,
    rtt_max   real,
    uptime_s  integer,       -- connection time; a drop = reconnect
    reconnect boolean NOT NULL DEFAULT false,
    PRIMARY KEY (link_id, at),
    FOREIGN KEY (link_id, tenant_id) REFERENCES wlink(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX wlink_sample_at ON wlink_sample (at);

ALTER TABLE wlink ENABLE ROW LEVEL SECURITY;
ALTER TABLE wlink FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON wlink USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
ALTER TABLE wlink_sample ENABLE ROW LEVEL SECURITY;
ALTER TABLE wlink_sample FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON wlink_sample USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON wlink, wlink_sample TO {app_role};
