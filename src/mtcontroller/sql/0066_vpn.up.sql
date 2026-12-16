-- VPN for clients (WireGuard, mockup 44): servers on the site's managed gateway and clients (people's devices).
-- The controller never has the client's private key; the PSK is only encrypted (SecretBox, context bound to the client).
CREATE TABLE vpn_server (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id    uuid NOT NULL,
    name       varchar(40) NOT NULL,
    slug       varchar(12) NOT NULL CHECK (slug ~ '^[a-z][a-z0-9]{0,11}$'),
    port       integer NOT NULL CHECK (port BETWEEN 1024 AND 65535),
    pool       cidr NOT NULL CHECK (family(pool) = 4 AND masklen(pool) BETWEEN 16 AND 29),
    mode       varchar(8) NOT NULL DEFAULT 'split' CHECK (mode IN ('split', 'full')),
    endpoint   varchar(253) NOT NULL DEFAULT '',
    dns        varchar(60) NOT NULL DEFAULT '',
    mtu        integer NOT NULL DEFAULT 1420 CHECK (mtu BETWEEN 1280 AND 1500),
    admin      boolean NOT NULL DEFAULT false,
    created_by uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, slug),
    UNIQUE (site_id, port),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE vpn_server ENABLE ROW LEVEL SECURITY;
ALTER TABLE vpn_server FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vpn_server USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vpn_server TO {app_role};

CREATE TABLE vpn_client (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    server_id   uuid NOT NULL,
    person      varchar(60) NOT NULL,
    device      varchar(40) NOT NULL DEFAULT '',
    slug        varchar(40) NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    address     inet NOT NULL CHECK (family(address) = 4 AND masklen(address) = 32),
    public_key  varchar(44) NOT NULL CHECK (public_key ~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'),
    psk_enc     bytea,
    psk_kv      integer,
    allowed     text NOT NULL DEFAULT '',
    expires_at  timestamptz,
    state       varchar(10) NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
    created_by  uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    UNIQUE (server_id, slug),
    FOREIGN KEY (server_id, tenant_id) REFERENCES vpn_server(id, tenant_id) ON DELETE CASCADE
);
-- address and key only for valid clients (a removed client frees its address)
CREATE UNIQUE INDEX vpn_client_addr ON vpn_client (server_id, address) WHERE state = 'active';
CREATE UNIQUE INDEX vpn_client_key ON vpn_client (public_key) WHERE state = 'active';
ALTER TABLE vpn_client ENABLE ROW LEVEL SECURITY;
ALTER TABLE vpn_client FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vpn_client USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vpn_client TO {app_role};
