SELECT set_config('app.operator', 'on', true);
DELETE FROM snmp_template t WHERE vendor = 'MikroTik' AND model = 'SwOS (porty)' AND builtin
  AND NOT EXISTS (SELECT 1 FROM ext_device e WHERE e.template_id = t.id);
