-- SwOS template: STP health from BRIDGE-MIB (dot1dStpTopChanges, dot1dStpTimeSinceTopologyChange in hundredths of a second).
-- A tree that rebuilds more often than once per 5 minutes is out of limits → the finding "value out of limits".
-- Only if nobody edited the template (it has an empty list of values).
SELECT set_config('app.operator', 'on', true);
UPDATE snmp_template SET version = version + 1, items = '[
  {"label": "Změny topologie STP", "oid": "1.3.6.1.2.1.17.2.4.0", "unit": "", "scale": 1, "min": null, "max": null},
  {"label": "Od poslední změny topologie STP", "oid": "1.3.6.1.2.1.17.2.3.0", "unit": "s", "scale": 0.01, "min": 300, "max": null}
]'::jsonb
WHERE vendor = 'MikroTik' AND model = 'SwOS (porty)' AND builtin AND items = '[]'::jsonb;
