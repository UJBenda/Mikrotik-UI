-- Site map memory (infra.py): so devices in the map do not jump between links when no cable moved.
-- seen      – the device's last non-empty view of neighbours ({port: [device_id…]}); when the device returns
-- no neighbours in an inventory, the map takes this instead of "I see nobody"
-- parent…   – the settled parent and the link ports; changes only after another parent comes out several times in a row (cand, cand_count)
CREATE TABLE infra_state (
    device_id   uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenant(id) ON DELETE RESTRICT,
    seen        jsonb,
    seen_at     timestamptz,
    pinned      boolean NOT NULL DEFAULT false,
    parent      uuid,
    parent_port varchar(100),
    uplink_port varchar(100),
    cand        jsonb,
    cand_count  integer NOT NULL DEFAULT 0,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (device_id, tenant_id) REFERENCES device(id, tenant_id) ON DELETE CASCADE
);

ALTER TABLE infra_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE infra_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON infra_state USING (mtc_is_operator() OR tenant_id = mtc_current_tenant());

GRANT SELECT, INSERT, UPDATE, DELETE ON infra_state TO {app_role};
