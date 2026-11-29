-- Šablony SNMP (snmptpl.py) a cizí zařízení čtená přes SNMP (extdev.py, druh 'snmp').
-- Šablona říká, co se z daného výrobce a modelu čte: porty (IF-MIB) a seznam hodnot (OID, popis, jednotka,
-- násobitel, meze). Je společná pro všechny zákazníky – spravuje ji provozovatel, zákazníci ji jen čtou.
-- `version` je verze šablony; zvýší se při každé změně obsahu.
CREATE TABLE snmp_template (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    vendor     varchar(60) NOT NULL,
    model      varchar(60) NOT NULL,
    version    integer NOT NULL DEFAULT 1,
    match_oid  varchar(120),                    -- začátek sysObjectID, podle kterého se šablona nabídne
    ports      boolean NOT NULL DEFAULT true,   -- číst tabulku rozhraní (IF-MIB)
    items      jsonb NOT NULL DEFAULT '[]',     -- [{label, oid, unit, scale, min, max}]
    builtin    boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES app_user(id),
    UNIQUE (vendor, model)
);

-- výchozí šablony (vkládají se před zapnutím RLS); druhá je ověřená na NanoStation 5AC loco (airOS 8.7, SNMP v1)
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

-- cizí zařízení přes SNMP: community je v zabaleném tajemství, uživatel ani certifikát nejsou
ALTER TABLE ext_device DROP CONSTRAINT ext_device_kind_check;
ALTER TABLE ext_device ADD CONSTRAINT ext_device_kind_check CHECK (kind IN ('airos', 'snmp'));
ALTER TABLE ext_device ALTER COLUMN username DROP NOT NULL;
ALTER TABLE ext_device ALTER COLUMN cert_fp DROP NOT NULL;
ALTER TABLE ext_device ADD COLUMN snmp_version smallint CHECK (snmp_version IN (1, 2));
ALTER TABLE ext_device ADD COLUMN template_id uuid REFERENCES snmp_template(id) ON DELETE RESTRICT;
ALTER TABLE ext_device ADD CONSTRAINT ext_device_kind_fields CHECK (
    (kind = 'airos' AND username IS NOT NULL AND cert_fp IS NOT NULL)
 OR (kind = 'snmp' AND snmp_version IS NOT NULL AND template_id IS NOT NULL));
