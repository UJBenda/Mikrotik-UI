-- Cizí zařízení (extdev.py): zařízení jiných výrobců, kterých se controller jen ptá na stav – nic v nich nemění.
-- Zatím druh 'airos' (Ubiquiti airOS 8 přes webové rozhraní). Heslo je zabalené SecretBoxem s kontextem
-- vázaným na záznam; cert_fp je připnutý otisk certifikátu zařízení (bez shody se přihlašovací údaje nepošlou).
CREATE TABLE ext_device (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id     uuid NOT NULL,
    kind        varchar(20) NOT NULL CHECK (kind IN ('airos')),
    address     varchar(64) NOT NULL,          -- IP adresa, volitelně s portem
    username    varchar(100) NOT NULL,
    wrapped_key bytea NOT NULL,
    ciphertext  bytea NOT NULL,
    key_version integer NOT NULL,
    cert_fp     varchar(64) NOT NULL CHECK (cert_fp ~ '^[0-9a-f]{64}$'),
    name        varchar(100) NOT NULL DEFAULT '',
    state       varchar(10) NOT NULL DEFAULT 'new' CHECK (state IN ('new', 'ok', 'error')),
    error       text,
    fails       integer NOT NULL DEFAULT 0,
    data        jsonb,                          -- poslední stav v naší podobě (extdev.normalize)
    polled_at   timestamptz,                    -- poslední pokus
    seen_at     timestamptz,                    -- poslední úspěšná odpověď
    link_lost   timestamptz,                    -- od kdy nemá spoj protistranu
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  uuid REFERENCES app_user(id),
    UNIQUE (id, tenant_id),
    UNIQUE (site_id, address),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ext_device_site ON ext_device (site_id);

-- průběh spoje pro graf (jeden řádek na zařízení a protistranu, po pěti minutách)
CREATE TABLE ext_sample (
    tenant_id     uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    ext_id        uuid NOT NULL,
    peer_mac      varchar(17) NOT NULL DEFAULT '',
    at            timestamptz NOT NULL DEFAULT now(),
    up            boolean NOT NULL,
    signal        smallint,       -- dBm, jak zařízení slyší protistranu
    signal_remote smallint,       -- dBm, jak protistrana slyší zařízení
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
