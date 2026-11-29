-- Výchozí šablona pro switche MikroTik se SwOS: porty (jména, stav, rychlost, provoz, chyby).
-- Podle výpisu z CSS106-1G-4P-1S (SwOS 2.16): sysObjectID 1.3.6.1.4.1.14988.2, 64bitová počítadla i přes SNMP v1.
SELECT set_config('app.operator', 'on', true);
INSERT INTO snmp_template (vendor, model, match_oid, ports, items, builtin)
SELECT 'MikroTik', 'SwOS (porty)', '1.3.6.1.4.1.14988.2', true, '[]', true
WHERE NOT EXISTS (SELECT 1 FROM snmp_template WHERE lower(vendor) = 'mikrotik' AND lower(model) = 'swos (porty)');
