-- Šablona SwOS: zdraví STP z BRIDGE-MIB (dot1dStpTopChanges, dot1dStpTimeSinceTopologyChange v setinách sekundy).
-- Strom, který se přestavuje častěji než jednou za 5 minut, je mimo meze → nález „hodnota mimo meze“.
-- Jen pokud šablonu nikdo neupravil (má prázdný seznam hodnot).
SELECT set_config('app.operator', 'on', true);
UPDATE snmp_template SET version = version + 1, items = '[
  {"label": "Změny topologie STP", "oid": "1.3.6.1.2.1.17.2.4.0", "unit": "", "scale": 1, "min": null, "max": null},
  {"label": "Od poslední změny topologie STP", "oid": "1.3.6.1.2.1.17.2.3.0", "unit": "s", "scale": 0.01, "min": 300, "max": null}
]'::jsonb
WHERE vendor = 'MikroTik' AND model = 'SwOS (porty)' AND builtin AND items = '[]'::jsonb;
