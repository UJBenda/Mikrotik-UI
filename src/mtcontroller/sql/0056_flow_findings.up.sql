-- Zjištění z provozu, která vznikají přímo v kolektoru z nezkrácených toků (skenování portů, hádání hesel).
-- Řádek = jeden zdroj podezřelého chování; last_at se posouvá, dokud trvá. Alert je aktivní 30 minut od last_at.
CREATE TABLE flow_finding (
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id   uuid NOT NULL,
    device_id uuid NOT NULL,
    kind      varchar(6) NOT NULL CHECK (kind IN ('scan', 'sweep', 'brute')),
    client    inet NOT NULL,
    peer      inet NOT NULL DEFAULT '0.0.0.0',      -- jen u hádání hesel: kdo se dobývá
    port      integer NOT NULL DEFAULT 0,
    detail    jsonb NOT NULL DEFAULT '{}',
    first_at  timestamptz NOT NULL DEFAULT now(),
    last_at   timestamptz NOT NULL DEFAULT now(),
    hits      integer NOT NULL DEFAULT 1,
    PRIMARY KEY (device_id, kind, client, peer, port),
    FOREIGN KEY (site_id, tenant_id) REFERENCES site(id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX flow_finding_last ON flow_finding (last_at);
ALTER TABLE flow_finding ENABLE ROW LEVEL SECURITY;
ALTER TABLE flow_finding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON flow_finding USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON flow_finding TO {app_role};

-- Pravidlo provozu skupiny: co je u jejích klientů normální. Nic neblokuje, porušení se jen hlásí.
ALTER TABLE grp ADD COLUMN rule varchar(12) NOT NULL DEFAULT 'none' CHECK (rule IN ('none', 'no_internet'));
