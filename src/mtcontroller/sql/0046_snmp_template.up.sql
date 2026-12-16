-- SNMP templates (snmptpl.py) and foreign devices read via SNMP (extdev.py, kind 'snmp').
-- A template says what is read from a given vendor and model: ports (IF-MIB) and a list of values (OID, description, unit,
-- multiplier, limits). It is shared by all customers – managed by the operator, customers only read it.
-- `version` is the template version; it is increased with every content change.
CREATE TABLE snmp_template (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    vendor     varchar(60) NOT NULL,
    model      varchar(60) NOT NULL,
    version    integer NOT NULL DEFAULT 1,
    match_oid  varchar(120),                    -- the sysObjectID prefix by which the template is offered
    ports      boolean NOT NULL DEFAULT true,   -- read the interface table (IF-MIB)
    items      jsonb NOT NULL DEFAULT '[]',     -- [{label, oid, unit, scale, min, max}]
    builtin    boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES app_user(id),
    UNIQUE (vendor, model)
);

-- default templates (inserted before RLS is enabled); the second one is verified on a NanoStation 5AC loco (airOS 8.7, SNMP v1)
INSERT INTO snmp_template (vendor, model, match_oid, ports, items, builtin) VALUES
 ('Obecné', 'Porty a systém (IF-MIB)', NULL, true, '[]', true),
 ('Ubiquiti', 'airMAX AC (airOS 8, SNMP v1)', '1.3.6.1.4.1.10002.1', true,
  '[{"label": "Frekvence", "oid": "1.3.6.1.4.1.41112.1.4.1.1.4.1", "unit": "MHz", "scale": 1, "min": null, "max": null},
    {"label": "Šířka kanálu", "oid": "1.3.6.1.4.1.41112.1.4.5.1.14.1", "unit": "MHz", "scale": 1, "min": null, "max": null},
    {"label": "Vysílací výkon", "oid": "1.3.6.1.4.1.41112.1.4.1.1.6.1", "unit": "dBm", "scale": 1, "min": null, "max": null},
    {"label": "Šum", "oid": "1.3.6.1.4.1.41112.1.4.5.1.8.1", "unit": "dBm", "scale": 1, "min": null, "max": null},
    {"label": "Připojených stanic", "oid": "1.3.6.1.4.1.41112.1.4.5.1.15.1", "unit": "", "scale": 1, "min": null, "max": null},
    {"label": "Volná paměť", "oid": "1.3.6.1.4.1.10002.1.1.1.1.2.0", "unit": "MB", "scale": 0.001, "min": 8, "max": null},
    {"label": "Zátěž (1 min)", "oid": "1.3.6.1.4.1.10002.1.1.1.4.2.1.3.1", "unit": "", "scale": 0.01, "min": null, "max": null}]',
  true);

ALTER TABLE snmp_template ENABLE ROW LEVEL SECURITY;
ALTER TABLE snmp_template FORCE ROW LEVEL SECURITY;
CREATE POLICY read_all ON snmp_template FOR SELECT USING (true);
CREATE POLICY operator_insert ON snmp_template FOR INSERT WITH CHECK (mtc_is_operator());
CREATE POLICY operator_update ON snmp_template FOR UPDATE USING (mtc_is_operator()) WITH CHECK (mtc_is_operator());
CREATE POLICY operator_delete ON snmp_template FOR DELETE USING (mtc_is_operator());
GRANT SELECT, INSERT, UPDATE, DELETE ON snmp_template TO {app_role};

-- a foreign device via SNMP: the community is in the wrapped secret, there is no user or certificate
ALTER TABLE ext_device DROP CONSTRAINT ext_device_kind_check;
ALTER TABLE ext_device ADD CONSTRAINT ext_device_kind_check CHECK (kind IN ('airos', 'snmp'));
ALTER TABLE ext_device ALTER COLUMN username DROP NOT NULL;
ALTER TABLE ext_device ALTER COLUMN cert_fp DROP NOT NULL;
ALTER TABLE ext_device ADD COLUMN snmp_version smallint CHECK (snmp_version IN (1, 2));
ALTER TABLE ext_device ADD COLUMN template_id uuid REFERENCES snmp_template(id) ON DELETE RESTRICT;
ALTER TABLE ext_device ADD CONSTRAINT ext_device_kind_fields CHECK (
    (kind = 'airos' AND username IS NOT NULL AND cert_fp IS NOT NULL)
 OR (kind = 'snmp' AND snmp_version IS NOT NULL AND template_id IS NOT NULL));
