-- Traffic detections created directly in the collector from untrimmed flows (port scanning, password guessing).
-- Row = one source of suspicious behaviour; last_at moves while it lasts. The alert is active for 30 minutes from last_at.
CREATE TABLE flow_finding (
    tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    site_id   uuid NOT NULL,
    device_id uuid NOT NULL,
    kind      varchar(6) NOT NULL CHECK (kind IN ('scan', 'sweep', 'brute')),
    client    inet NOT NULL,
    peer      inet NOT NULL DEFAULT '0.0.0.0',      -- only for password guessing: who is trying to break in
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

-- Group traffic rule: what is normal for its clients. It blocks nothing, violations are only reported.
ALTER TABLE grp ADD COLUMN rule varchar(12) NOT NULL DEFAULT 'none' CHECK (rule IN ('none', 'no_internet'));
