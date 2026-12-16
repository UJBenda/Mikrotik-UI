-- Foreign devices (extdev.py): devices of other vendors the controller only polls for state – it changes nothing in them.
-- So far the kind 'airos' (Ubiquiti airOS 8 via the web interface). The password is wrapped by SecretBox with a context
-- bound to the record; cert_fp is the pinned fingerprint of the device certificate (without a match the credentials are not sent).
CREATE TABLE ext_device (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id     uuid NOT NULL,
    kind        varchar(20) NOT NULL CHECK (kind IN ('airos')),
    address     varchar(64) NOT NULL,          -- IP address, optionally with a port
    username    varchar(100) NOT NULL,
    wrapped_key bytea NOT NULL,
    ciphertext  bytea NOT NULL,
    key_version integer NOT NULL,
    cert_fp     varchar(64) NOT NULL CHECK (cert_fp ~ '^[0-9a-f]{64}$'),
    name        varchar(100) NOT NULL DEFAULT '',
    state       varchar(10) NOT NULL DEFAULT 'new' CHECK (state IN ('new', 'ok', 'error')),
    error       text,
    fails       integer NOT NULL DEFAULT 0,
    data        jsonb,                          -- the last state in our form (extdev.normalize)
    polled_at   timestamptz,                    -- the last attempt
    seen_at     timestamptz,                    -- the last successful answer
    link_lost   timestamptz,                    -- since when the link has had no peer
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  uuid REFERENCES app_user(id),
    UNIQUE (id, tenant_id),
    UNIQUE (site_id, address),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ext_device_site ON ext_device (site_id);

-- link course for the chart (one row per device and peer, every five minutes)
CREATE TABLE ext_sample (
    tenant_id     uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    ext_id        uuid NOT NULL,
    peer_mac      varchar(17) NOT NULL DEFAULT '',
    at            timestamptz NOT NULL DEFAULT now(),
    up            boolean NOT NULL,
    signal        smallint,       -- dBm, how the device hears the peer
    signal_remote smallint,       -- dBm, how the peer hears the device
    cap_dl        integer,        -- kb/s, kapacita AP → stanice
    cap_ul        integer,
    PRIMARY KEY (ext_id, peer_mac, at),
    FOREIGN KEY (ext_id, tenant_id) REFERENCES ext_device(id, tenant_id) ON DELETE CASCADE
);

ALTER TABLE ext_device ENABLE ROW LEVEL SECURITY;
ALTER TABLE ext_device FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ext_device USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
ALTER TABLE ext_sample ENABLE ROW LEVEL SECURITY;
ALTER TABLE ext_sample FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ext_sample USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON ext_device, ext_sample TO {app_role};
