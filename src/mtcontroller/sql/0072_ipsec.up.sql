-- IPsec tunnels to third-party peers (mockup 49): one section for all tunnels of the site's managed gateway.
-- p1 = IKE profile {"enc": [...], "hash": "sha256", "prf": "auto", "dh": [...], "lifetime_s", "dpd_s", "dpd_fail", "natt"}
-- p2 = ESP proposal {"enc": [...], "auth": [...], "pfs": "ecp256", "lifetime_s", "level"}
-- pairs = [{"local": "10.20.95.0/24", "remote": "172.16.5.0/24", "as": "10.99.88.0/24" | null}]
-- PSK and the XAuth password only encrypted (SecretBox, context bound to the tunnel); the peer CA is public (PEM).
CREATE TABLE ipsec_tunnel (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id       uuid NOT NULL,
    name          varchar(40) NOT NULL,
    slug          varchar(10) NOT NULL CHECK (slug ~ '^[a-z][a-z0-9]{0,9}$'),
    peer_host     varchar(253) NOT NULL,
    vendor        varchar(16) NOT NULL DEFAULT '',
    exchange      varchar(10) NOT NULL DEFAULT 'ike2' CHECK (exchange IN ('ike2', 'main', 'aggressive')),
    passive       boolean NOT NULL DEFAULT false,
    auth          varchar(10) NOT NULL DEFAULT 'psk' CHECK (auth IN ('psk', 'cert', 'psk_xauth')),
    psk_enc       bytea,
    psk_kv        integer,
    psk_gen       integer NOT NULL DEFAULT 0,
    xauth_user    varchar(64),
    xauth_enc     bytea,
    xauth_kv      integer,
    my_id_type    varchar(8) NOT NULL DEFAULT 'auto' CHECK (my_id_type IN ('auto', 'address', 'fqdn', 'email')),
    my_id         varchar(253) NOT NULL DEFAULT '',
    their_id_type varchar(8) NOT NULL DEFAULT 'auto' CHECK (their_id_type IN ('auto', 'address', 'fqdn', 'email')),
    their_id      varchar(253) NOT NULL DEFAULT '',
    their_ca      text,
    cert_gen      integer NOT NULL DEFAULT 1,
    p1            jsonb NOT NULL,
    p2            jsonb NOT NULL,
    pairs         jsonb NOT NULL,
    allow_weak    boolean NOT NULL DEFAULT false,
    mss           boolean NOT NULL DEFAULT true,
    enabled       boolean NOT NULL DEFAULT true,
    created_by    uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, slug),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ipsec_tunnel_site ON ipsec_tunnel (site_id);
ALTER TABLE ipsec_tunnel ENABLE ROW LEVEL SECURITY;
ALTER TABLE ipsec_tunnel FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ipsec_tunnel USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON ipsec_tunnel TO {app_role};
