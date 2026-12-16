-- VPN (mockup 44, second step): gateway services and the reaction to abuse at the server; limit, time and replacement at the client;
-- one-time invitations (remote handover), connection history.
ALTER TABLE vpn_server ADD COLUMN svc_dns boolean NOT NULL DEFAULT true;
ALTER TABLE vpn_server ADD COLUMN svc_ping boolean NOT NULL DEFAULT true;
ALTER TABLE vpn_server ADD COLUMN on_misuse varchar(8) NOT NULL DEFAULT 'alert' CHECK (on_misuse IN ('alert', 'disable'));

ALTER TABLE vpn_client ADD COLUMN limit_mbps integer CHECK (limit_mbps BETWEEN 1 AND 10000);
ALTER TABLE vpn_client ADD COLUMN hours jsonb;
ALTER TABLE vpn_client ADD COLUMN replaces uuid;
ALTER TABLE vpn_client ADD COLUMN flag_kind varchar(20);
ALTER TABLE vpn_client ADD COLUMN flag_text varchar(300);
ALTER TABLE vpn_client ADD COLUMN flag_at timestamptz;
ALTER TABLE vpn_client ADD COLUMN disabled_at timestamptz;

CREATE TABLE vpn_invite (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    server_id    uuid NOT NULL,
    person       varchar(60) NOT NULL,
    device       varchar(40) NOT NULL DEFAULT '',
    expires_at   timestamptz,
    limit_mbps   integer CHECK (limit_mbps BETWEEN 1 AND 10000),
    hours        jsonb,
    replaces     uuid,
    token_hash   varchar(64) NOT NULL UNIQUE,
    code_hash    varchar(64) NOT NULL,
    valid_until  timestamptz NOT NULL,
    attempts     integer NOT NULL DEFAULT 0,
    used_at      timestamptz,
    client_id    uuid,
    cancelled_at timestamptz,
    created_by   uuid REFERENCES app_user(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (server_id, tenant_id) REFERENCES vpn_server(id, tenant_id) ON DELETE CASCADE
);
ALTER TABLE vpn_invite ENABLE ROW LEVEL SECURITY;
ALTER TABLE vpn_invite FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vpn_invite USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vpn_invite TO {app_role};

-- connection history (from the gateway: last handshake, from where, transfer); "from where" = location data – deleted after 90 days
CREATE TABLE vpn_session (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    client_id   uuid NOT NULL REFERENCES vpn_client(id) ON DELETE CASCADE,
    started_at  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    endpoint    inet,
    cc          varchar(2),
    asn         varchar(120),
    rx0         bigint NOT NULL DEFAULT 0,
    tx0         bigint NOT NULL DEFAULT 0,
    rx          bigint NOT NULL DEFAULT 0,
    tx          bigint NOT NULL DEFAULT 0,
    flag        varchar(20)
);
CREATE INDEX vpn_session_client ON vpn_session (client_id, started_at DESC);
CREATE INDEX vpn_session_at ON vpn_session (started_at);
ALTER TABLE vpn_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE vpn_session FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vpn_session USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON vpn_session TO {app_role};
