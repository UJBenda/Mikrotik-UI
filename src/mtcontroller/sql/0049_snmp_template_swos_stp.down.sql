SELECT set_config('app.operator', 'on', true);
UPDATE snmp_template SET version = version + 1, items = '[]'::jsonb
WHERE vendor = 'MikroTik' AND model = 'SwOS (porty)' AND builtin
  AND items @> '[{"oid": "1.3.6.1.2.1.17.2.4.0"}]'::jsonb AND jsonb_array_length(items) = 2;
