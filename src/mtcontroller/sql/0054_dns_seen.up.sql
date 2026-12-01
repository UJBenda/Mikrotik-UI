-- Jména cílů provozu: co si klienti u brány přeložili (DNS paměť brány) → adresa × jméno, naposledy viděno.
-- Slouží jen k popisu protistran v přehledu provozu; drží se 30 dní od posledního výskytu.
CREATE TABLE dns_seen (
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id   uuid NOT NULL,
    ip        inet NOT NULL,
    name      varchar(253) NOT NULL,
    seen_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (site_id, ip),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX dns_seen_at ON dns_seen (seen_at);
ALTER TABLE dns_seen ENABLE ROW LEVEL SECURITY;
ALTER TABLE dns_seen FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON dns_seen USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON dns_seen TO {app_role};
ALTER TABLE device ADD COLUMN dns_at timestamptz;
