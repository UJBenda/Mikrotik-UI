-- Countries and networks (ASN) of traffic destinations: address ranges from the DB-IP Lite database (CC BY 4.0). Shared by all customers,
-- written only by the operator (import from the command line).
CREATE TABLE geo_range (
    kind  varchar(7) NOT NULL CHECK (kind IN ('country', 'asn')),
    start inet NOT NULL,
    stop  inet NOT NULL,
    value varchar(120) NOT NULL,                 -- country code | "AS13335 Cloudflare, Inc."
    PRIMARY KEY (kind, start)
);
CREATE TABLE geo_meta (
    kind      varchar(7) PRIMARY KEY CHECK (kind IN ('country', 'asn')),
    loaded_at timestamptz NOT NULL DEFAULT now(),
    rows      integer NOT NULL,
    source    varchar(200) NOT NULL
);
ALTER TABLE geo_range ENABLE ROW LEVEL SECURITY;
ALTER TABLE geo_range FORCE ROW LEVEL SECURITY;
CREATE POLICY read_all ON geo_range FOR SELECT USING (true);
CREATE POLICY operator_insert ON geo_range FOR INSERT WITH CHECK (mtc_is_operator());
CREATE POLICY operator_delete ON geo_range FOR DELETE USING (mtc_is_operator());
ALTER TABLE geo_meta ENABLE ROW LEVEL SECURITY;
ALTER TABLE geo_meta FORCE ROW LEVEL SECURITY;
CREATE POLICY read_all ON geo_meta FOR SELECT USING (true);
CREATE POLICY operator_insert ON geo_meta FOR INSERT WITH CHECK (mtc_is_operator());
CREATE POLICY operator_update ON geo_meta FOR UPDATE USING (mtc_is_operator()) WITH CHECK (mtc_is_operator());
CREATE POLICY operator_delete ON geo_meta FOR DELETE USING (mtc_is_operator());
GRANT SELECT, INSERT, UPDATE, DELETE ON geo_range, geo_meta TO {app_role};
