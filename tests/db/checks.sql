-- Schema checks: tenant isolation (RLS), append-only audit,
-- one-time adoption tokens, integrity rules.
-- Run by tests/db/run.sh against an empty test DB.
\set ON_ERROR_STOP on

-- the data are prepared by the operator
SET ROLE mtc_app;
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO tenant (id, name, tunnel_block) VALUES
  ('00000000-0000-0000-0000-0000000000a1', 'Firma A', '10.200.1.0/24'),
  ('00000000-0000-0000-0000-0000000000b1', 'Firma B', '10.200.2.0/24');
INSERT INTO site (id, tenant_id, name) VALUES
  ('00000000-0000-0000-0000-00000000a5a1', '00000000-0000-0000-0000-0000000000a1', 'Praha'),
  ('00000000-0000-0000-0000-00000000b5b1', '00000000-0000-0000-0000-0000000000b1', 'Brno');
INSERT INTO device (tenant_id, site_id, serial, state, tunnel_ip) VALUES
  ('00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-00000000a5a1', 'SER-A1', 'adopted', '10.200.1.1'),
  ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000b5b1', 'SER-B1', 'adopted', '10.200.2.1');
INSERT INTO app_user (id, email, password_hash) VALUES
  ('00000000-0000-0000-0000-0000000000ee', 'admin@example.cz', 'x');
COMMIT;

-- 1) without a context the application sees nothing
DO $$ BEGIN
  IF (SELECT count(*) FROM device) <> 0 THEN
    RAISE EXCEPTION 'FAIL: bez tenant kontextu jsou vidět zařízení';
  END IF;
  RAISE NOTICE 'OK 1 bez kontextu nic';
END $$;

-- 2) tenant A sees only its own
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT array_agg(serial) FROM device) <> ARRAY['SER-A1']::varchar[] THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí cizí zařízení';
  END IF;
  IF (SELECT count(*) FROM tenant) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí cizího tenanta';
  END IF;
  RAISE NOTICE 'OK 2 tenant vidí jen svoje';
END $$;

-- 3) tenant A must not write a device into tenant B
DO $$ BEGIN
  BEGIN
    INSERT INTO device (tenant_id, serial) VALUES ('00000000-0000-0000-0000-0000000000b1', 'EVIL');
    RAISE EXCEPTION 'FAIL: zápis do cizího tenanta prošel';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'OK 3 zápis do cizího tenanta odmítnut';
  END;
END $$;

-- 4) tenant A must not move a foreign device to itself or change it
DO $$
DECLARE n int;
BEGIN
  UPDATE device SET identity = 'x' WHERE serial = 'SER-B1';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A změnil zařízení tenanta B'; END IF;
  RAISE NOTICE 'OK 4 cizí zařízení nelze měnit';
END $$;

-- 5) a device cannot be assigned to a site of another tenant
DO $$ BEGIN
  BEGIN
    UPDATE device SET site_id = '00000000-0000-0000-0000-00000000b5b1' WHERE serial = 'SER-A1';
    RAISE EXCEPTION 'FAIL: zařízení přiřazeno k cizí lokalitě';
  EXCEPTION WHEN foreign_key_violation THEN
    RAISE NOTICE 'OK 5 cizí lokalita odmítnuta';
  END;
END $$;

-- 6) a tenant must not create tenants
DO $$ BEGIN
  BEGIN
    INSERT INTO tenant (name, tunnel_block) VALUES ('X', '10.200.9.0/24');
    RAISE EXCEPTION 'FAIL: tenant založil tenanta';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'OK 6 zakládání tenantů jen provozovatel';
  END;
END $$;

-- 7) audit: writing only for its own tenant, update/delete forbidden
INSERT INTO audit_log (tenant_id, action) VALUES ('00000000-0000-0000-0000-0000000000a1', 'test.ok');
DO $$ BEGIN
  BEGIN
    INSERT INTO audit_log (tenant_id, action) VALUES ('00000000-0000-0000-0000-0000000000b1', 'test.evil');
    RAISE EXCEPTION 'FAIL: audit zapsán do cizího tenanta';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'OK 7a audit do cizího tenanta odmítnut';
  END;
  BEGIN
    UPDATE audit_log SET action = 'x';
    RAISE EXCEPTION 'FAIL: audit šel změnit';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'OK 7b UPDATE auditu odmítnut (práva)';
  END;
  BEGIN
    DELETE FROM audit_log;
    RAISE EXCEPTION 'FAIL: audit šel smazat';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'OK 7c DELETE auditu odmítnut (práva)';
  END;
END $$;
COMMIT;

-- 8) the audit is append-only even for the schema owner:
-- a) RLS has no policy for UPDATE/DELETE → the owner changes no row,
-- b) even if they disabled RLS, the trigger stops them.
RESET ROLE;
SET ROLE mtc_owner;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$
DECLARE n int;
BEGIN
  UPDATE audit_log SET action = 'x';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'FAIL: vlastník změnil audit přes RLS'; END IF;
  RAISE NOTICE 'OK 8a RLS nepustí UPDATE auditu';
END $$;
ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY;
DO $$ BEGIN
  BEGIN
    DELETE FROM audit_log;
    RAISE EXCEPTION 'FAIL: vlastník smazal audit bez RLS';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM LIKE 'FAIL%' THEN RAISE; END IF;
    RAISE NOTICE 'OK 8b trigger zastaví DELETE i bez RLS';
  END;
END $$;
ROLLBACK;

-- 9) an adoption token only once
RESET ROLE;
SET ROLE mtc_app;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
INSERT INTO adoption_token (id, tenant_id, token_hash, created_by, expires_at)
VALUES ('00000000-0000-0000-0000-00000000070c', '00000000-0000-0000-0000-0000000000a1',
        repeat('a', 64), '00000000-0000-0000-0000-0000000000ee', now() + interval '1 hour');
UPDATE adoption_token SET used_at = now(),
  used_by_device = (SELECT id FROM device WHERE serial = 'SER-A1')
  WHERE id = '00000000-0000-0000-0000-00000000070c';
DO $$ BEGIN
  BEGIN
    UPDATE adoption_token SET used_at = now() WHERE id = '00000000-0000-0000-0000-00000000070c';
    RAISE EXCEPTION 'FAIL: token použit dvakrát';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM LIKE 'FAIL%' THEN RAISE; END IF;
    RAISE NOTICE 'OK 9 token jen jednou';
  END;
END $$;

-- 10) an adopted device must have a tunnel IP and a site
DO $$ BEGIN
  BEGIN
    INSERT INTO device (tenant_id, serial, state) VALUES ('00000000-0000-0000-0000-0000000000a1', 'SER-A2', 'adopted');
    RAISE EXCEPTION 'FAIL: adoptované zařízení bez IP prošlo';
  EXCEPTION WHEN check_violation THEN
    RAISE NOTICE 'OK 10 adoptované zařízení vyžaduje IP a lokalitu';
  END;
END $$;
COMMIT;

-- 12) command queue: a tenant neither sees nor inserts a command for a foreign device
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_command (tenant_id, device_id, kind)
SELECT tenant_id, id, 'reboot' FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_command) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí příkazy tenanta B';
  END IF;
  BEGIN
    INSERT INTO device_command (tenant_id, device_id, kind)
    SELECT '00000000-0000-0000-0000-0000000000a1', id, 'reboot' FROM device WHERE serial = 'SER-B1';
    -- SELECT from device under RLS returns nothing, so it inserts nothing; we try directly too:
    INSERT INTO device_command (tenant_id, device_id, kind)
    VALUES ('00000000-0000-0000-0000-0000000000b1',
            (SELECT id FROM device LIMIT 1), 'reboot');
    RAISE EXCEPTION 'FAIL: příkaz do cizího tenanta prošel';
  EXCEPTION WHEN insufficient_privilege OR not_null_violation THEN
    RAISE NOTICE 'OK 12 fronta příkazů izolovaná';
  END;
END $$;
COMMIT;

-- 13) inventory, backups and plans: tenant isolation
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_inventory (tenant_id, device_id, section, data)
SELECT tenant_id, id, 'resource', '{"x":1}' FROM device WHERE serial = 'SER-B1';
INSERT INTO device_backup (tenant_id, device_id, size_bytes, sha256, content_sha, changed, wrapped_key, ciphertext)
SELECT tenant_id, id, 1, repeat('a',64), repeat('a',64), true, '\x00', '\x00' FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_inventory) + (SELECT count(*) FROM device_backup) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí inventuru nebo zálohy tenanta B';
  END IF;
  BEGIN
    INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, basis_sha)
    VALUES ('00000000-0000-0000-0000-0000000000b1',
            (SELECT id FROM device LIMIT 1), 'ntp', 'x', '{}', '', repeat('a',64));
    RAISE EXCEPTION 'FAIL: plán do cizího tenanta prošel';
  EXCEPTION WHEN insufficient_privilege OR not_null_violation THEN
    RAISE NOTICE 'OK 13 inventura, zálohy a plány izolované';
  END;
  BEGIN
    UPDATE device_backup SET size_bytes = 2;
    RAISE EXCEPTION 'FAIL: zálohu šlo upravit';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'OK 13b zálohy nejdou upravovat';
  END;
END $$;
COMMIT;

-- 14) alerts: tenant isolation, one open alert per key
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO alert (tenant_id, device_id, kind, severity, message)
SELECT tenant_id, id, 'offline', 'critical', 'x' FROM device WHERE serial = 'SER-B1';
DO $$ BEGIN
  BEGIN
    INSERT INTO alert (tenant_id, device_id, kind, severity, message)
    SELECT tenant_id, id, 'offline', 'critical', 'y' FROM device WHERE serial = 'SER-B1';
    RAISE EXCEPTION 'FAIL: dva otevřené alerty se stejným klíčem';
  EXCEPTION WHEN unique_violation THEN
    RAISE NOTICE 'OK 14a jeden otevřený alert na klíč';
  END;
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM alert) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí alerty tenanta B'; END IF;
  RAISE NOTICE 'OK 14b alerty izolované';
END $$;
COMMIT;

-- 11) the superadmin role must be global
BEGIN;
DO $$ BEGIN
  BEGIN
    INSERT INTO role_binding (user_id, role, tenant_id)
    VALUES ('00000000-0000-0000-0000-0000000000ee', 'superadmin', '00000000-0000-0000-0000-0000000000a1');
    RAISE EXCEPTION 'FAIL: superadmin vázaný na tenanta';
  EXCEPTION WHEN check_violation THEN
    RAISE NOTICE 'OK 11 superadmin jen globálně';
  END;
END $$;
COMMIT;

-- 15) RouterOS changelogs: anyone may read, only the operator may write
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO ros_release (version, changelog) VALUES ('7.20.5', 'x');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM ros_release) <> 1 THEN RAISE EXCEPTION 'FAIL: tenant nevidí changelog'; END IF;
  BEGIN
    INSERT INTO ros_release (version, changelog) VALUES ('7.20.6', 'evil');
    RAISE EXCEPTION 'FAIL: tenant zapsal changelog';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  UPDATE ros_release SET changelog = 'evil';
  IF (SELECT changelog FROM ros_release WHERE version = '7.20.5') <> 'x' THEN
    RAISE EXCEPTION 'FAIL: tenant změnil changelog';
  END IF;
  RAISE NOTICE 'OK 15 changelogy čte každý, zapisuje jen provozovatel';
END $$;
COMMIT;

-- 16) staged updates isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO upgrade_job (tenant_id, site_id, steps)
SELECT tenant_id, id, '[]' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM upgrade_job) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí úlohy tenanta B'; END IF;
  BEGIN
    INSERT INTO upgrade_job (tenant_id, site_id, steps)
    SELECT '00000000-0000-0000-0000-0000000000b1', id, '[]' FROM site LIMIT 1;
    RAISE EXCEPTION 'FAIL: tenant A založil úlohu tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 16 postupné aktualizace izolované';
END $$;
COMMIT;

-- 17) client history isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO client (tenant_id, site_id, mac)
SELECT tenant_id, id, 'AA:BB:CC:DD:EE:FF' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM client) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí klienty tenanta B'; END IF;
  UPDATE client SET hostname = 'evil';
  DELETE FROM client;
  RAISE NOTICE 'OK 17 historie klientů izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM client WHERE hostname IS NULL) <> 1 THEN RAISE EXCEPTION 'FAIL: tenant A změnil klienty B'; END IF;
END $$;
COMMIT;

-- 18) port profiles isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO port_profile (tenant_id, name, pvid) VALUES ('00000000-0000-0000-0000-0000000000b1', 'B trunk', 1);
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM port_profile) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí profily tenanta B'; END IF;
  DELETE FROM port_profile;
  BEGIN
    INSERT INTO port_profile (tenant_id, name, pvid) VALUES ('00000000-0000-0000-0000-0000000000b1', 'evil', 1);
    RAISE EXCEPTION 'FAIL: tenant A založil profil tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 18 profily portů izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM port_profile) <> 1 THEN RAISE EXCEPTION 'FAIL: tenant A smazal profil B'; END IF;
  -- 18b) "*" = all site VLANs (built-in trunk); otherwise only a list of numbers
  INSERT INTO port_profile (tenant_id, name, pvid, tagged, builtin)
    VALUES ('00000000-0000-0000-0000-0000000000b1', 'B vše', 1, '*', true);
  BEGIN
    INSERT INTO port_profile (tenant_id, name, tagged) VALUES ('00000000-0000-0000-0000-0000000000b1', 'B zlé', '*,10');
    RAISE EXCEPTION 'FAIL: tagged „*,10“ prošlo kontrolou';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  DELETE FROM port_profile WHERE name = 'B vše';
  RAISE NOTICE 'OK 18b trunk profil „všechny VLAN“';
END $$;
COMMIT;

-- 19) port history isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO port_event (tenant_id, device_id, port, field, old, new)
SELECT tenant_id, id, 'ether1', 'link', 'up', 'down' FROM device WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM port_event) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí historii portů tenanta B'; END IF;
  DELETE FROM port_event;
  RAISE NOTICE 'OK 19 historie portů izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM port_event) <> 1 THEN RAISE EXCEPTION 'FAIL: tenant A smazal historii portů B'; END IF;
END $$;
COMMIT;

-- 20) client notes isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO client_note (tenant_id, mac, note) VALUES ('00000000-0000-0000-0000-0000000000b1', 'AA:BB:CC:00:00:01', 'B');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM client_note) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí poznámky tenanta B'; END IF;
  UPDATE client_note SET note = 'x';
  BEGIN
    INSERT INTO client_note (tenant_id, mac, note) VALUES ('00000000-0000-0000-0000-0000000000b1', 'AA:BB:CC:00:00:02', 'A do B');
    RAISE EXCEPTION 'FAIL: tenant A zapsal poznámku tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 20 poznámky ke klientům izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT note FROM client_note WHERE mac = 'AA:BB:CC:00:00:01') <> 'B' THEN RAISE EXCEPTION 'FAIL: tenant A změnil poznámku B'; END IF;
END $$;
COMMIT;

-- 20b) client sessions isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO client_session (tenant_id, site_id, mac)
  SELECT tenant_id, id, 'AA:BB:CC:00:00:01' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM client_session) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí relace klientů tenanta B'; END IF;
  UPDATE client_session SET ended_at = now();
  BEGIN
    INSERT INTO client_session (tenant_id, site_id, mac)
      SELECT '00000000-0000-0000-0000-0000000000b1', id, 'AA:BB:CC:00:00:02' FROM site LIMIT 1;
    INSERT INTO client_session (tenant_id, site_id, mac)
      VALUES ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000dead', 'AA:BB:CC:00:00:03');
    RAISE EXCEPTION 'FAIL: tenant A zapsal relaci klienta tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 20b relace klientů izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM client_session WHERE ended_at IS NULL) <> 1 THEN RAISE EXCEPTION 'FAIL: tenant A změnil relaci B'; END IF;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'client_session') THEN
    RAISE EXCEPTION 'FAIL: client_session bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20c) hourly device averages isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_hourly (tenant_id, device_id, hour, cpu_sum, cpu_max, mem_sum, samples, last_at)
  SELECT tenant_id, id, date_trunc('hour', now()), 10, 10, 40, 1, now() FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_hourly) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí hodinové průměry tenanta B'; END IF;
  UPDATE device_hourly SET cpu_max = 99;
  BEGIN
    INSERT INTO device_hourly (tenant_id, device_id, hour, last_at)
      SELECT '00000000-0000-0000-0000-0000000000b1', id, date_trunc('hour', now()) - interval '1 hour', now()
      FROM device WHERE serial = 'SER-A1';
    RAISE EXCEPTION 'FAIL: tenant A zapsal hodinový průměr tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 20c hodinové průměry zařízení izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT cpu_max FROM device_hourly) <> 10 THEN RAISE EXCEPTION 'FAIL: tenant A změnil hodinový průměr B'; END IF;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'device_hourly') THEN
    RAISE EXCEPTION 'FAIL: device_hourly bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20d) port error counters isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO port_error_hourly (tenant_id, device_id, name, hour, fcs)
  SELECT tenant_id, id, 'ether1', date_trunc('hour', now()), 7 FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM port_error_hourly) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí chyby portů tenanta B'; END IF;
  UPDATE port_error_hourly SET fcs = 0;
  BEGIN
    INSERT INTO port_error_hourly (tenant_id, device_id, name, hour)
      SELECT '00000000-0000-0000-0000-0000000000b1', id, 'ether1', date_trunc('hour', now()) FROM device WHERE serial = 'SER-A1';
    RAISE EXCEPTION 'FAIL: tenant A zapsal chyby portu tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 20d chybové čítače portů izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT fcs FROM port_error_hourly) <> 7 THEN RAISE EXCEPTION 'FAIL: tenant A změnil chyby portu B'; END IF;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'port_error_hourly') THEN
    RAISE EXCEPTION 'FAIL: port_error_hourly bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20e) wireless links and their measurements isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO wlink (tenant_id, site_id, kind, a_device, a_iface, a_mac, b_device, b_iface, b_mac)
  SELECT d.tenant_id, d.site_id, 'wifi', d.id, 'wifi1', 'AA:AA:AA:00:00:01', d.id, 'wifi2', 'AA:AA:AA:00:00:02'
  FROM device d WHERE d.serial = 'SER-B1';
INSERT INTO wlink_sample (tenant_id, link_id, up, signal_a) SELECT tenant_id, id, true, -60 FROM wlink;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wlink) <> 0 OR (SELECT count(*) FROM wlink_sample) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí spoje tenanta B'; END IF;
  UPDATE wlink SET muted = true;
  UPDATE wlink_sample SET signal_a = 0;
  BEGIN
    INSERT INTO wlink_sample (tenant_id, link_id, up)
      SELECT '00000000-0000-0000-0000-0000000000b1', gen_random_uuid(), true;
    RAISE EXCEPTION 'FAIL: tenant A zapsal měření spoje tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 20e bezdrátové spoje izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT muted FROM wlink) OR (SELECT signal_a FROM wlink_sample) <> -60 THEN
    RAISE EXCEPTION 'FAIL: tenant A změnil spoj tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('wlink', 'wlink_sample') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: wlink/wlink_sample bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20f) device backup rules isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_backup_policy (tenant_id, mode, keep) VALUES ('00000000-0000-0000-0000-0000000000b1', 'follow', 30);
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_backup_policy) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí pravidla záloh tenanta B'; END IF;
  UPDATE device_backup_policy SET keep = 1;
  BEGIN
    INSERT INTO device_backup_policy (tenant_id) VALUES ('00000000-0000-0000-0000-0000000000b1');
    RAISE EXCEPTION 'FAIL: tenant A zapsal pravidla záloh tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR unique_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 20f pravidla záloh zařízení izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT keep FROM device_backup_policy) <> 30 THEN RAISE EXCEPTION 'FAIL: tenant A změnil pravidla záloh tenanta B'; END IF;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'device_backup_policy') THEN
    RAISE EXCEPTION 'FAIL: device_backup_policy bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20g) records of unmanaged switches isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO unmanaged_port (tenant_id, site_id, device_id, port, clients)
SELECT d.tenant_id, d.site_id, d.id, 'ether9', 3 FROM device d
WHERE d.tenant_id = '00000000-0000-0000-0000-0000000000b1' AND d.site_id IS NOT NULL LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM unmanaged_port) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí nespravované porty tenanta B'; END IF;
  UPDATE unmanaged_port SET approved = true;
  RAISE NOTICE 'OK 20g nespravované porty izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM unmanaged_port WHERE approved) THEN RAISE EXCEPTION 'FAIL: tenant A schválil nespravovaný port tenanta B'; END IF;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'unmanaged_port') THEN
    RAISE EXCEPTION 'FAIL: unmanaged_port bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20h) internet measurements isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO wan_probe (tenant_id, site_id, device_id, target, loss, rtt_avg)
SELECT d.tenant_id, d.site_id, d.id, '1.1.1.1', 0, 5 FROM device d
WHERE d.tenant_id = '00000000-0000-0000-0000-0000000000b1' AND d.site_id IS NOT NULL LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wan_probe) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí měření internetu tenanta B'; END IF;
  RAISE NOTICE 'OK 20h měření internetu izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'wan_probe') THEN
    RAISE EXCEPTION 'FAIL: wan_probe bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20i) topology snapshots and client moves isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO infra_snapshot (tenant_id, site_id, sig, data)
SELECT d.tenant_id, d.site_id, 'x', '{"nodes": []}'::jsonb FROM device d
WHERE d.tenant_id = '00000000-0000-0000-0000-0000000000b1' AND d.site_id IS NOT NULL LIMIT 1;
INSERT INTO client_move (tenant_id, site_id, mac, device_id, port)
SELECT d.tenant_id, d.site_id, 'AA:BB:CC:00:00:99', d.id, 'ether1' FROM device d
WHERE d.tenant_id = '00000000-0000-0000-0000-0000000000b1' AND d.site_id IS NOT NULL LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM infra_snapshot) <> 0 OR (SELECT count(*) FROM client_move) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí snímky topologie nebo přesuny klientů tenanta B'; END IF;
  RAISE NOTICE 'OK 20i snímky topologie a přesuny klientů izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('infra_snapshot', 'client_move') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: infra_snapshot / client_move bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20j) traffic by client (NetFlow) isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up)
SELECT d.tenant_id, d.site_id, d.id, date_trunc('hour', now()), '192.168.88.10', '1.1.1.1', 6, 443, 1000 FROM device d
WHERE d.tenant_id = '00000000-0000-0000-0000-0000000000b1' AND d.site_id IS NOT NULL LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM flow_hourly) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí provoz klientů tenanta B'; END IF;
  RAISE NOTICE 'OK 20j provoz podle klientů izolovaný';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'flow_hourly' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: flow_hourly bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20k) prepared devices isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_prep (tenant_id, site_id, name, model, data)
SELECT s.tenant_id, s.id, 'sw-priprava', 'CRS328-24P-4S+', '{}'::jsonb FROM site s
WHERE s.tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_prep) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí připravená zařízení tenanta B'; END IF;
  RAISE NOTICE 'OK 20k připravená zařízení izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'device_prep' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: device_prep bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20l) alert mutes isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO alert_mute (tenant_id, kind, until) VALUES ('00000000-0000-0000-0000-0000000000b1', 'offline', now() + interval '1 hour');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM alert_mute) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí ztlumení tenanta B'; END IF;
  RAISE NOTICE 'OK 20l ztlumení upozornění izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'alert_mute' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: alert_mute bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 20m) map memory (infra_state) under FORCE RLS
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'infra_state' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: infra_state bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename = 'infra_state' AND qual LIKE '%mtc_current_tenant()%') <> 1 THEN
    RAISE EXCEPTION 'FAIL: infra_state bez politiky tenanta'; END IF;
  RAISE NOTICE 'OK 20m paměť mapy pod RLS';
END $$;
COMMIT;

-- 20n) foreign devices (ext_device, ext_sample) under FORCE RLS
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('ext_device', 'ext_sample') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: ext_device / ext_sample bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename IN ('ext_device', 'ext_sample') AND qual LIKE '%mtc_current_tenant()%') <> 2 THEN
    RAISE EXCEPTION 'FAIL: ext_device / ext_sample bez politiky tenanta'; END IF;
  RAISE NOTICE 'OK 20n cizí zařízení pod RLS';
END $$;
COMMIT;

-- 20o) SNMP templates: shared by all, a customer only reads them
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'snmp_template' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: snmp_template bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename = 'snmp_template' AND cmd IN ('INSERT', 'UPDATE', 'DELETE')
        AND coalesce(qual, '') || coalesce(with_check, '') LIKE '%mtc_is_operator()%') <> 3 THEN
    RAISE EXCEPTION 'FAIL: snmp_template smí měnit i zákazník'; END IF;
  IF (SELECT count(*) FROM snmp_template WHERE builtin) < 2 THEN
    RAISE EXCEPTION 'FAIL: chybí výchozí šablony SNMP'; END IF;
  RAISE NOTICE 'OK 20o šablony SNMP jen pro čtení zákazníkem';
END $$;
COMMIT;

-- 20p) configuration change history isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'config_change' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: config_change bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename = 'config_change'
        AND qual LIKE '%mtc_current_tenant()%' AND qual LIKE '%mtc_is_operator()%') <> 1 THEN
    RAISE EXCEPTION 'FAIL: config_change bez politiky tenanta'; END IF;
  RAISE NOTICE 'OK 20p historie změn konfigurace izolovaná';
END $$;
COMMIT;

-- 20q) groups isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('grp', 'grp_member', 'flow_5min', 'dns_seen', 'flow_finding') AND relrowsecurity AND relforcerowsecurity) <> 5 THEN
    RAISE EXCEPTION 'FAIL: grp / grp_member / flow_5min bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename IN ('grp', 'grp_member')
        AND qual LIKE '%mtc_current_tenant()%' AND qual LIKE '%mtc_is_operator()%') <> 2 THEN
    RAISE EXCEPTION 'FAIL: grp / grp_member bez politiky tenanta'; END IF;
  RAISE NOTICE 'OK 20q skupiny izolované';
END $$;
COMMIT;

-- 20r) countries and networks: shared data, only the operator writes
BEGIN;
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('geo_range', 'geo_meta') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: geo_range / geo_meta bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename IN ('geo_range', 'geo_meta') AND cmd = 'INSERT'
        AND with_check LIKE '%mtc_is_operator()%') <> 2 THEN
    RAISE EXCEPTION 'FAIL: geo_range / geo_meta smí zapisovat i někdo jiný než provozovatel'; END IF;
  RAISE NOTICE 'OK 20r země a sítě zapisuje jen provozovatel';
END $$;
COMMIT;

-- 20s) incidents isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'incident' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: incident bez FORCE RLS'; END IF;
  IF (SELECT count(*) FROM pg_policies WHERE tablename = 'incident'
        AND qual LIKE '%mtc_current_tenant()%' AND qual LIKE '%mtc_is_operator()%') <> 1 THEN
    RAISE EXCEPTION 'FAIL: incident bez politiky tenanta'; END IF;
  RAISE NOTICE 'OK 20s incidenty izolované';
END $$;
COMMIT;

-- 21) device exceptions (managed mode) isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_intent (tenant_id, device_id, ports)
  SELECT tenant_id, id, '{"ether2": {"mode": "trunk"}}' FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_intent) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí výjimky zařízení tenanta B'; END IF;
  UPDATE device_intent SET ports = '{}';
  DELETE FROM device_intent;
  BEGIN
    INSERT INTO device_intent (tenant_id, device_id)
      VALUES ('00000000-0000-0000-0000-0000000000b1', (SELECT id FROM device LIMIT 1));
    RAISE EXCEPTION 'FAIL: tenant A zapsal výjimku tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR not_null_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 21 výjimky zařízení izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT ports->'ether2'->>'mode' FROM device_intent) IS DISTINCT FROM 'trunk' THEN
    RAISE EXCEPTION 'FAIL: tenant A změnil výjimky zařízení B';
  END IF;
END $$;
COMMIT;

-- 22) Wi-Fi networks (SSID, encrypted password) isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO site_ssid (id, tenant_id, site_id, ssid, vlan_id, psk_wrapped_key, psk_ciphertext)
  VALUES ('00000000-0000-0000-0000-00000000551d', '00000000-0000-0000-0000-0000000000b1',
          '00000000-0000-0000-0000-00000000b5b1', 'Brno-WiFi', 10, '\x00', '\x00');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM site_ssid) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí SSID tenanta B'; END IF;
  UPDATE site_ssid SET ssid = 'x';
  DELETE FROM site_ssid;
  BEGIN
    INSERT INTO site_ssid (id, tenant_id, site_id, ssid, vlan_id, psk_wrapped_key, psk_ciphertext)
      VALUES (gen_random_uuid(), '00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000b5b1',
              'evil', 10, '\x00', '\x00');
    RAISE EXCEPTION 'FAIL: tenant A založil SSID tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 22 SSID izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT ssid FROM site_ssid) IS DISTINCT FROM 'Brno-WiFi' THEN RAISE EXCEPTION 'FAIL: tenant A změnil SSID B'; END IF;
END $$;
COMMIT;

-- 23) default passwords from labels isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO factory_password (tenant_id, serial, wrapped_key, ciphertext)
  VALUES ('00000000-0000-0000-0000-0000000000b1', 'HG409B1', '\x00', '\x00');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM factory_password) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí hesla tenanta B'; END IF;
  UPDATE factory_password SET note = 'x';
  DELETE FROM factory_password;
  BEGIN
    INSERT INTO factory_password (tenant_id, serial, wrapped_key, ciphertext)
      VALUES ('00000000-0000-0000-0000-0000000000b1', 'EVIL1', '\x00', '\x00');
    RAISE EXCEPTION 'FAIL: tenant A zapsal heslo tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 23 výchozí hesla izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM factory_password WHERE note IS NULL) <> 1 THEN RAISE EXCEPTION 'FAIL: tenant A změnil heslo B'; END IF;
END $$;
COMMIT;

-- 24) client logos isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO client_logo (tenant_id, scope, key, mime, data, sha)
  VALUES ('00000000-0000-0000-0000-0000000000b1', 'vendor', 'apple', 'image/png', '\x89504e47', 'abcdefabcdefabcd');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM client_logo) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí loga tenanta B'; END IF;
  UPDATE client_logo SET sha = 'xxxxxxxxxxxxxxxx';
  DELETE FROM client_logo;
  BEGIN
    INSERT INTO client_logo (tenant_id, scope, key, mime, data, sha)
      VALUES ('00000000-0000-0000-0000-0000000000b1', 'vendor', 'evil', 'image/png', '\x00', 'abcdefabcdefabcd');
    RAISE EXCEPTION 'FAIL: tenant A zapsal logo tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO client_logo (tenant_id, scope, key, mime, data, sha)
      VALUES ('00000000-0000-0000-0000-0000000000a1', 'vendor', 'svg', 'image/svg+xml', '\x00', 'abcdefabcdefabcd');
    RAISE EXCEPTION 'FAIL: SVG logo prošlo';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 24 loga klientů izolovaná, jen rastrové obrázky';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT sha FROM client_logo WHERE key = 'apple') <> 'abcdefabcdefabcd' THEN RAISE EXCEPTION 'FAIL: tenant A změnil logo B'; END IF;
END $$;
COMMIT;

-- 25) device logs and speed tests isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO device_log (tenant_id, device_id, severity, message)
  SELECT tenant_id, id, 6, 'log B' FROM device WHERE serial = 'SER-B1';
INSERT INTO device_log_day (tenant_id, device_id, day, lines, bytes)
  SELECT tenant_id, id, current_date, 1, 10 FROM device WHERE serial = 'SER-B1';
INSERT INTO bw_test (tenant_id, from_device, to_device, address)
  SELECT tenant_id, id, id, '10.0.0.1' FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_log) + (SELECT count(*) FROM device_log_day) + (SELECT count(*) FROM bw_test) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí logy nebo testy tenanta B'; END IF;
  DELETE FROM device_log; DELETE FROM bw_test; DELETE FROM device_log_day;
  BEGIN
    INSERT INTO device_log (tenant_id, device_id, severity, message)
      VALUES ('00000000-0000-0000-0000-0000000000b1', (SELECT id FROM device LIMIT 1), 6, 'podvrh');
    RAISE EXCEPTION 'FAIL: tenant A zapsal log tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation OR not_null_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 25 logy a testy rychlosti izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM device_log) <> 1 OR (SELECT count(*) FROM bw_test) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal logy nebo testy B'; END IF;
END $$;
COMMIT;

-- 26) Wi-Fi events and client samples isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO wifi_event (tenant_id, device_id, mac, kind) SELECT tenant_id, id, 'AA:BB:CC:00:00:09', 'connected' FROM device WHERE serial = 'SER-B1';
INSERT INTO wifi_sample (tenant_id, device_id, mac, signal) SELECT tenant_id, id, 'AA:BB:CC:00:00:09', -60 FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wifi_event) + (SELECT count(*) FROM wifi_sample) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí Wi-Fi události tenanta B'; END IF;
  DELETE FROM wifi_event; DELETE FROM wifi_sample;
  BEGIN
    INSERT INTO wifi_event (tenant_id, device_id, mac, kind)
      VALUES ('00000000-0000-0000-0000-0000000000b1', (SELECT id FROM device LIMIT 1), 'AA:BB:CC:00:00:09', 'other');
    RAISE EXCEPTION 'FAIL: tenant A zapsal Wi-Fi událost tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation OR not_null_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 26 Wi-Fi události izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wifi_event) <> 1 OR (SELECT count(*) FROM wifi_sample) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal Wi-Fi data B'; END IF;
END $$;
COMMIT;

-- 27) Wi-Fi networks from the scan (spoofed APs) isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO wifi_bss (tenant_id, site_id, bssid, ssid, kind)
  VALUES ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000b5b1', 'AA:BB:CC:00:00:10', 'Firma', 'rogue');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wifi_bss) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí sken Wi-Fi tenanta B'; END IF;
  UPDATE wifi_bss SET acknowledged = true; DELETE FROM wifi_bss;
  BEGIN
    INSERT INTO wifi_bss (tenant_id, site_id, bssid, kind)
      VALUES ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000b5b1', 'AA:BB:CC:00:00:11', 'neighbor');
    RAISE EXCEPTION 'FAIL: tenant A zapsal sken tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    -- a site of tenant B with tenant_id A: the composite foreign key does not allow it
    INSERT INTO wifi_bss (tenant_id, site_id, bssid, kind)
      VALUES ('00000000-0000-0000-0000-0000000000a1', '00000000-0000-0000-0000-00000000b5b1', 'AA:BB:CC:00:00:12', 'neighbor');
    RAISE EXCEPTION 'FAIL: sken navázaný na cizí lokalitu';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 27 sken Wi-Fi izolovaný';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wifi_bss WHERE NOT acknowledged) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A změnil sken Wi-Fi B'; END IF;
END $$;
COMMIT;

-- 28) operator settings and backup targets: a tenant neither sees nor writes anything
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO system_setting (key, data) VALUES ('backup', '{"enabled": true}');
INSERT INTO backup_target (kind, name) VALUES ('nextcloud', 'nc');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM system_setting) <> 0 OR (SELECT count(*) FROM backup_target) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant vidí nastavení/cíle záloh provozovatele'; END IF;
  UPDATE backup_target SET enabled = false; DELETE FROM system_setting;
  BEGIN
    INSERT INTO backup_target (kind, name) VALUES ('nextcloud', 'cizi');
    RAISE EXCEPTION 'FAIL: tenant založil cíl záloh';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO system_setting (key, data) VALUES ('x', '{}');
    RAISE EXCEPTION 'FAIL: tenant zapsal nastavení provozovatele';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 28 nastavení a cíle záloh jen pro provozovatele';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM system_setting) <> 1 OR (SELECT count(*) FROM backup_target WHERE enabled) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant změnil nastavení provozovatele'; END IF;
END $$;
COMMIT;

-- 29) notification targets: only the operator
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO notify_target (kind, name) VALUES ('telegram', 'tg');
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM notify_target) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant vidí cíle notifikací provozovatele'; END IF;
  UPDATE notify_target SET enabled = false;
  BEGIN
    INSERT INTO notify_target (kind, name) VALUES ('slack', 'cizi');
    RAISE EXCEPTION 'FAIL: tenant založil cíl notifikací';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 29 cíle notifikací jen pro provozovatele';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM notify_target WHERE enabled) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant změnil cíl notifikací'; END IF;
END $$;
COMMIT;

-- 30) WinBox sessions through the controller isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO winbox_session (tenant_id, site_id, device_id, username, grp, port, allow_ip, connect_host, expires_at, max_until)
SELECT d.tenant_id, d.site_id, d.id, 'mtc-wbx-test-0001', 'full', 40999, '192.0.2.1', 'c.test', now() + interval '30 minutes',
       now() + interval '4 hours'
FROM device d WHERE d.tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM winbox_session) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí relace WinBoxu tenanta B'; END IF;
  UPDATE winbox_session SET status = 'closed';
  RAISE NOTICE 'OK 30 relace WinBoxu izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM winbox_session WHERE status = 'open') <> 1 THEN RAISE EXCEPTION 'FAIL: tenant A ukončil relaci tenanta B'; END IF;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE relname = 'winbox_session') THEN
    RAISE EXCEPTION 'FAIL: winbox_session bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 31) IPAM: records of subnets and reserved addresses isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO ipam_subnet (tenant_id, site_id, cidr, name)
  SELECT tenant_id, NULL, '10.50.0.0/16', 'plán B' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
INSERT INTO ipam_reserve (tenant_id, site_id, ip_from, ip_to, note)
  SELECT tenant_id, id, '10.50.1.10', '10.50.1.12', 'B' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM ipam_subnet) + (SELECT count(*) FROM ipam_reserve) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí IPAM tenanta B'; END IF;
  DELETE FROM ipam_reserve; DELETE FROM ipam_subnet;
  BEGIN
    INSERT INTO ipam_subnet (tenant_id, cidr) VALUES ('00000000-0000-0000-0000-0000000000b1', '10.60.0.0/16');
    RAISE EXCEPTION 'FAIL: tenant A zapsal podsíť tenantovi B';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'OK 31 IPAM izolovaný';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM ipam_subnet) <> 1 OR (SELECT count(*) FROM ipam_reserve) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal IPAM tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('ipam_subnet', 'ipam_reserve') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: IPAM bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 32) VPN: WireGuard servers and clients isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO vpn_server (tenant_id, site_id, name, slug, port, pool)
  SELECT tenant_id, id, 'Kancelar B', 'kancelar', 51820, '10.250.4.0/24' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
INSERT INTO vpn_client (tenant_id, server_id, person, slug, address, public_key)
  SELECT tenant_id, id, 'Jan', 'jan', '10.250.4.2/32', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' FROM vpn_server LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM vpn_server) + (SELECT count(*) FROM vpn_client) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí VPN tenanta B'; END IF;
  DELETE FROM vpn_client; DELETE FROM vpn_server;
  BEGIN
    INSERT INTO vpn_server (tenant_id, site_id, name, slug, port, pool)
      SELECT '00000000-0000-0000-0000-0000000000b1', id, 'x', 'x', 51821, '10.250.9.0/24' FROM site LIMIT 1;
    RAISE EXCEPTION 'FAIL: tenant A zapsal VPN server tenantovi B';
  EXCEPTION WHEN insufficient_privilege OR foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'OK 32 VPN izolovaná';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM vpn_server) <> 1 OR (SELECT count(*) FROM vpn_client) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal VPN tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('vpn_server', 'vpn_client') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: VPN bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 33) VPN: invitations and connection history isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO vpn_invite (tenant_id, server_id, person, token_hash, code_hash, valid_until)
  SELECT tenant_id, id, 'Eva', repeat('a', 64), repeat('b', 64), now() + interval '1 day' FROM vpn_server LIMIT 1;
INSERT INTO vpn_session (tenant_id, client_id, started_at, last_seen, endpoint)
  SELECT tenant_id, id, now(), now(), '89.24.1.2' FROM vpn_client LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM vpn_invite) + (SELECT count(*) FROM vpn_session) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí pozvánky / historii VPN tenanta B'; END IF;
  DELETE FROM vpn_invite; DELETE FROM vpn_session;
  RAISE NOTICE 'OK 33 VPN pozvánky a historie izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM vpn_invite) <> 1 OR (SELECT count(*) FROM vpn_session) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal pozvánky / historii VPN tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('vpn_invite', 'vpn_session') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: pozvánky / historie VPN bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 34) PtMP: radio mode and transmitter clients isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO wradio (tenant_id, site_id, ref, role)
  SELECT tenant_id, id, 'ext:00000000-0000-0000-0000-0000000000e1', 'ptmp_ap' FROM site WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
INSERT INTO wstation (tenant_id, site_id, ap_ref, sta_mac, name)
  SELECT tenant_id, site_id, ref, 'AA:BB:CC:00:11:22', 'Kůlna' FROM wradio LIMIT 1;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wradio) + (SELECT count(*) FROM wstation) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí rádia / klienty PtMP tenanta B'; END IF;
  DELETE FROM wradio; DELETE FROM wstation;
  RAISE NOTICE 'OK 34 PtMP izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM wradio) <> 1 OR (SELECT count(*) FROM wstation) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal rádia / klienty PtMP tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname IN ('wradio', 'wstation') AND relrowsecurity AND relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'FAIL: PtMP bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 35) WireGuard between sites isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO site (id, tenant_id, name) VALUES
  ('00000000-0000-0000-0000-00000000b5b2', '00000000-0000-0000-0000-0000000000b1', 'Brno 2');
INSERT INTO s2s_link (tenant_id, name, slug, site_a, site_b, paths) VALUES
  ('00000000-0000-0000-0000-0000000000b1', 'Spoj', 'spoj', '00000000-0000-0000-0000-00000000b5b1',
   '00000000-0000-0000-0000-00000000b5b2', '[]'::jsonb);
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM s2s_link) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí spoje mezi lokalitami tenanta B'; END IF;
  DELETE FROM s2s_link;
  RAISE NOTICE 'OK 35 spoje mezi lokalitami izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM s2s_link) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal spoj tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname = 's2s_link' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: s2s_link bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- 36) device console dictionary isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relname = 'console_dict' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: console_dict bez FORCE RLS'; END IF;
END $$;
INSERT INTO console_dict (tenant_id, device_id, version, path, kids)
  SELECT tenant_id, id, '7.20', 'ip', '{}'::jsonb FROM device WHERE tenant_id = '00000000-0000-0000-0000-0000000000b1' LIMIT 1;
DO $$ BEGIN
  IF (SELECT count(*) FROM console_dict WHERE version = '7.20') <> 1 THEN RAISE EXCEPTION 'FAIL: test 36 bez zařízení'; END IF;
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM console_dict WHERE version = '7.20') <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí slovník konzole tenanta B'; END IF;
  RAISE NOTICE 'OK 36 slovník konzole izolovaný';
END $$;
COMMIT;

-- 37) IPsec tunnels isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO ipsec_tunnel (tenant_id, site_id, name, slug, peer_host, p1, p2, pairs) VALUES
  ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-00000000b5b1', 'Partner', 'partner', 'vpn.partner.cz',
   '{}'::jsonb, '{}'::jsonb, '[]'::jsonb);
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM ipsec_tunnel) <> 0 THEN
    RAISE EXCEPTION 'FAIL: tenant A vidí tunely IPsec tenanta B'; END IF;
  DELETE FROM ipsec_tunnel;
  RAISE NOTICE 'OK 37 tunely IPsec izolované';
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM ipsec_tunnel) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A smazal tunel IPsec tenanta B'; END IF;
  IF (SELECT count(*) FROM pg_class WHERE relname = 'ipsec_tunnel' AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
    RAISE EXCEPTION 'FAIL: ipsec_tunnel bez FORCE RLS'; END IF;
END $$;
COMMIT;

-- personal RouterOS accounts: passwords and device states isolated between tenants
BEGIN;
SELECT set_config('app.operator', 'on', true);
INSERT INTO ros_account (user_id, name) VALUES ('00000000-0000-0000-0000-0000000000ee', 'admin1');
INSERT INTO ros_account_tenant (tenant_id, user_id, wrapped_key, ciphertext, rev)
  VALUES ('00000000-0000-0000-0000-0000000000b1', '00000000-0000-0000-0000-0000000000ee', 'k', 'c', 1);
INSERT INTO ros_account_device (device_id, tenant_id, state)
  SELECT id, tenant_id, '{"admin1": {"g": "full", "r": 1}}' FROM device WHERE serial = 'SER-B1';
COMMIT;
BEGIN;
SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-0000000000a1', true);
DO $$ BEGIN
  IF (SELECT count(*) FROM ros_account_tenant) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí hesla účtů tenanta B'; END IF;
  IF (SELECT count(*) FROM ros_account_device) <> 0 THEN RAISE EXCEPTION 'FAIL: tenant A vidí účty na zařízeních tenanta B'; END IF;
  UPDATE ros_account_tenant SET rev = 9;
  DELETE FROM ros_account_device;
END $$;
COMMIT;
BEGIN;
SELECT set_config('app.operator', 'on', true);
DO $$ DECLARE t text; BEGIN
  IF (SELECT rev FROM ros_account_tenant) <> 1 OR (SELECT count(*) FROM ros_account_device) <> 1 THEN
    RAISE EXCEPTION 'FAIL: tenant A změnil účty tenanta B'; END IF;
  FOREACH t IN ARRAY ARRAY['ros_account_tenant', 'ros_account_device'] LOOP
    IF (SELECT count(*) FROM pg_class WHERE relname = t AND relrowsecurity AND relforcerowsecurity) <> 1 THEN
      RAISE EXCEPTION 'FAIL: % bez FORCE RLS', t; END IF;
    IF (SELECT count(*) FROM pg_policies WHERE tablename = t
          AND qual LIKE '%mtc_current_tenant()%' AND qual LIKE '%mtc_is_operator()%') <> 1 THEN
      RAISE EXCEPTION 'FAIL: % bez politiky tenanta', t; END IF;
  END LOOP;
  RAISE NOTICE 'OK osobní účty RouterOS izolované';
END $$;
COMMIT;

-- manual changes: the app role writes only the decision and the backup links, never who did what; a decision
-- needs its time; a pinned backup is the only thing it may change on a backup
BEGIN;
DO $$ BEGIN
  IF has_column_privilege('mtc_app', 'config_change', 'actor', 'UPDATE')
     OR has_column_privilege('mtc_app', 'config_change', 'commands', 'UPDATE')
     OR has_column_privilege('mtc_app', 'config_change', 'at', 'UPDATE') THEN
    RAISE EXCEPTION 'FAIL: aplikace smí přepsat, kdo a co změnil'; END IF;
  IF NOT has_column_privilege('mtc_app', 'config_change', 'decision', 'UPDATE') THEN
    RAISE EXCEPTION 'FAIL: aplikace nesmí zapsat rozhodnutí o ruční změně'; END IF;
  IF has_column_privilege('mtc_app', 'device_backup', 'ciphertext', 'UPDATE')
     OR NOT has_column_privilege('mtc_app', 'device_backup', 'pinned_until', 'UPDATE') THEN
    RAISE EXCEPTION 'FAIL: práva k záloze zařízení (jen připnutí)'; END IF;
  IF (SELECT count(*) FROM pg_constraint WHERE conname = 'config_change_decided') <> 1 THEN
    RAISE EXCEPTION 'FAIL: rozhodnutí bez času'; END IF;
  RAISE NOTICE 'OK ruční změny: jen rozhodnutí, ne přepis záznamu';
END $$;
COMMIT;

RESET ROLE;
\echo ALL CHECKS PASSED
