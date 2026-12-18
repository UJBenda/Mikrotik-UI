"""End-to-end: inventory, metrics, backups, NTP plans, detail and topology."""

import copy
import re
import tempfile
from pathlib import Path

from fixtures import legacy_per_vlan_bridges, modern
from helpers import AsgiClient, FakeProvider, drop_db, fresh_db, make_managed, make_settings, new_box
from test_flow import PASSWORD, _login

from mtcontroller import auth, backup, inventory, services
from mtcontroller.db import operator_scope, tenant_scope
from mtcontroller.plans import MONITORED
from mtcontroller.web.app import AppState, create_app
from mtcontroller.worker import __main__ as worker


def _env():
    db, name = fresh_db()
    tmp = Path(tempfile.mkdtemp())
    settings = make_settings(tmp)
    box = new_box()
    app = create_app(AppState(settings, db, box, [FakeProvider()]))
    from mtcontroller.web import admin as _admin
    _admin._attempts.clear()
    with operator_scope(db) as tx:
        uid = auth.create_user(tx, "admin@example.cz", PASSWORD)
        tx.execute("INSERT INTO role_binding (user_id, role) VALUES (%(u)s, 'superadmin')", {"u": uid})
    t = services.create_tenant(db, settings, "Firma")
    s = services.create_site(db, t["id"], "Praha")
    return db, name, settings, box, app, str(t["id"]), str(s["id"])


def _adopted(db, box, tid, sid, serial, ip, identity):
    with tenant_scope(db, tid) as tx:
        d = tx.fetchone(
            """INSERT INTO device (tenant_id, site_id, serial, state, tunnel_ip, identity, ros_version,
                                   api_cert_fingerprint, checkin_key_hash, last_checkin_at)
               VALUES (%(t)s, %(s)s, %(se)s, 'adopted', %(ip)s, %(i)s, '7.20.1 (stable)', %(fp)s, %(k)s, now())
               RETURNING id""",
            {"t": tid, "s": sid, "se": serial, "ip": ip, "i": identity, "fp": "ab" * 32,
             "k": services.token_hash("key-" + serial)})
        services.put_secret(tx, box, tid, d["id"], "api_password", "pw-" + serial)
        services.put_secret(tx, box, tid, d["id"], "checkin_key", "key-" + serial)
    return str(d["id"])


def test_inventory_metrics_and_detail():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        inv_gw, inv_sw = modern(), legacy_per_vlan_bridges()
        inv_gw["neighbors"] = [{"interface": "ether1", "mac-address": "AA:00:00:00:00:01", "identity": "sw"}]
        inv_gw["resource"] = {"version": "7.24.1 (stable)", "board-name": "RB5009UG+S+", "uptime": "1d",
                              "free-memory": "500", "total-memory": "1000"}

        # worker: inventory via a fake REST API
        from test_inventory_backup import FakeApi
        apis = {"10.200.1.1": inv_gw, "10.200.1.2": inv_sw}

        def fake_device_api(tx, box_, dev, timeout=10.0):
            inv = apis[dev["tunnel_ip"]]
            resp = {}
            for s in inventory.SECTIONS:  # several sections may read the same path (bridge_ports/stp_ports)
                if s.name in inv or s.path not in resp:
                    resp[s.path] = inv.get(s.name, [])
            return FakeApi(resp)

        orig = services.device_api
        services.device_api = fake_device_api
        try:
            assert worker.poll_inventory(db, box) == 2
            assert worker.poll_inventory(db, box) == 0  # do 5 minut znovu ne
            # second sample 5 minutes later for the rate computation
            with operator_scope(db) as tx:
                tx.execute("UPDATE interface_sample SET at = at - interval '5 minutes'")
                tx.execute("UPDATE device SET inventory_at = NULL")
            inv_gw["interfaces"][0]["rx-byte"] = str(1000 + 300 * 1000 * 1000 // 8)  # +1 Mbit/s * 300 s
            assert worker.poll_inventory(db, box) == 2
        finally:
            services.device_api = orig
        assert inventory.rollup(db) > 0
        with tenant_scope(db, tid) as tx:
            h = tx.fetchone("SELECT rx_bps_avg FROM interface_hourly WHERE device_id = %(d)s AND name = 'ether1'",
                            {"d": gw})
        assert 990_000 <= h["rx_bps_avg"] <= 1_010_000, h

        c = _login(app)
        r = c.get(f"/api/admin/tenants/{tid}/devices/{gw}")
        assert r.status_code == 200, r.text
        det = r.json()
        assert det["device"]["model"] == "RB5009UG+S+" and det["summary"]["memory_used_pct"] == 50
        assert det["vlan"]["status"] == "conforming"
        assert any(w["severity"] == "critical" for w in det["warnings"])  # 7.24.1
        assert det["modules"]["ntp"] == "observe"
        r = c.get(f"/api/admin/tenants/{tid}/devices/{sw}/vlan-migration")
        assert r.json()["analysis"]["status"] == "legacy" and r.json()["plan"]["ok"]
        topo = c.get(f"/api/admin/tenants/{tid}/sites/{sid}/topology").json()
        assert any({e["a"], e["b"]} == {gw, sw} for e in topo["edges"])
        m = c.get(f"/api/admin/tenants/{tid}/devices/{gw}/metrics?interface=ether1").json()
        assert m and m[0]["name"] == "ether1"
    finally:
        drop_db(name)


def test_ntp_plan_flow():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        cl = _adopted(db, box, tid, sid, "AP1", "10.200.1.2", "ap")
        inv_gw = modern()
        inv_cl = copy.deepcopy(modern())
        inv_cl["addresses"] = [{"address": "10.0.10.30/24", "interface": "vlan10", "disabled": "false", "dynamic": "false"}]
        inventory.store(db, tid, gw, inv_gw, [])
        inventory.store(db, tid, cl, inv_cl, [])

        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        # policy: the primary must be from the site
        r = c.post(f"{base}/sites/{sid}/policy/ntp", json_body={"primary_device_id": gw, "timezone": "Europe/Prague"})
        assert r.status_code == 200, r.text
        # monitored devices are only read: no plan, the reason says what to do
        r = c.post(f"{base}/sites/{sid}/plans/ntp")
        res = {x["device_id"]: x for x in r.json()}
        assert res[gw]["result"] == "skipped" and res[gw]["reason"] == MONITORED
        assert c.post(f"{base}/devices/{gw}/modules", json_body={"module": "ntp", "mode": "manage"}).status_code == 400
        make_managed(db, gw)
        make_managed(db, cl)
        r = c.post(f"{base}/sites/{sid}/plans/ntp")
        res = {x["device_id"]: x for x in r.json()}
        assert res[gw]["result"] == "plan" and res[cl]["result"] == "plan"
        plans = c.get(f"{base}/plans").json()
        p_gw = next(p for p in plans if p["device_id"] == gw)
        p_cl = next(p for p in plans if p["device_id"] == cl)
        assert "ntp server set enabled=yes" in p_gw["script"]
        assert 'servers="10.0.10.2,tik.cesnet.cz"' in p_cl["script"]

        assert c.post(f"{base}/devices/{gw}/modules", json_body={"module": "vlan", "mode": "manage"}).status_code == 400
        r = c.post(f"{base}/plans/{p_gw['id']}/approve")
        assert r.status_code == 200, r.text

        # the check-in delivers the plan, the ack marks it as applied
        dev = AsgiClient(app, "checkin.test")
        r = dev.post("/api/checkin", json_body={"sstp": "up"}, headers={"authorization": "Bearer key-GW1"})
        assert "/system ntp server set enabled=yes" in r.text
        cid = int(re.search(r"ack\\?\?id=(\d+)", r.text).group(1))
        dev.post(f"/api/checkin/ack?id={cid}&status=done", headers={"authorization": "Bearer key-GW1"})
        with tenant_scope(db, tid) as tx:
            st = tx.fetchone("SELECT status FROM config_plan WHERE id = %(i)s", {"i": p_gw["id"]})["status"]
            inv_at = tx.fetchone("SELECT inventory_at FROM device WHERE id = %(d)s", {"d": gw})["inventory_at"]
        assert st == "applied" and inv_at is None  # the inventory is read again

        # a device change between creation and approval → the plan lapses
        inv_cl["ntp_client"] = {"enabled": "true", "servers": "1.2.3.4"}
        inventory.store(db, tid, cl, inv_cl, [])
        r = c.post(f"{base}/plans/{p_cl['id']}/approve")
        assert r.status_code == 400 and "změnila" in r.text
        assert c.post(f"{base}/plans/{p_cl['id']}/approve").status_code == 400  # no longer a draft
    finally:
        drop_db(name)


def test_backups_store_diff_and_rbac():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        e1 = "# 2026-10-17 20:00:00 by RouterOS 7.20.1\n/system identity set name=gw\n/user add name=x password=tajne1\n"
        e2 = e1.replace("2026-10-17", "2026-10-18")  # only the header → unchanged
        e3 = e2.replace("name=gw", "name=gw2")
        b1 = backup.store(db, box, tid, gw, e1)
        b2 = backup.store(db, box, tid, gw, e2)
        b3 = backup.store(db, box, tid, gw, e3)
        assert b1["changed"] and not b2["changed"] and b3["changed"]
        with operator_scope(db) as tx:
            raw = [bytes(r["ciphertext"]) for r in tx.fetchall("SELECT ciphertext FROM device_backup")]
            actions = [r["action"] for r in tx.fetchall("SELECT action FROM audit_log")]
        assert all(b"tajne1" not in x for x in raw)  # backups only encrypted
        assert actions.count("device.config_changed") == 1  # drift only on a real change

        admin = _login(app)
        base = f"/api/admin/tenants/{tid}/devices/{gw}/backups"
        d = admin.get(f"{base}/{b3['id']}/diff").json()
        assert "+/system identity set name=gw2" in d["diff"] and "tajne1" not in d["diff"]
        dl = admin.get(f"{base}/{b3['id']}/download")
        assert dl.status_code == 200 and "tajne1" in dl.text and "attachment" in dl.headers["content-disposition"]

        # a technician may diff, but not download the whole export with passwords
        with operator_scope(db) as tx:
            u = auth.create_user(tx, "tech@firma.cz", PASSWORD)
            tx.execute("INSERT INTO role_binding (user_id, role, tenant_id) VALUES (%(u)s, 'technician', %(t)s)",
                       {"u": u, "t": tid})
        tech = _login(app, "tech@firma.cz")
        assert tech.get(f"{base}/{b3['id']}/diff").status_code == 200
        assert tech.get(f"{base}/{b3['id']}/download").status_code == 404
        # backup request
        assert tech.post(f"/api/admin/tenants/{tid}/devices/{gw}/backup").status_code == 200
    finally:
        drop_db(name)


def test_update_check_and_indicator():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        from test_inventory_backup import FakeApi
        calls = []

        def fake_device_api(tx, box_, dev, timeout=10.0):
            api = FakeApi({("POST", "/system/package/update/check-for-updates"): [{"status": "New version is available"}]})
            calls.append(api)
            return api

        orig = services.device_api
        services.device_api = fake_device_api
        try:
            assert worker.check_updates(db, box) == 1
            assert worker.check_updates(db, box) == 0  # do 24 h znovu ne
        finally:
            services.device_api = orig
        inventory.store(db, tid, gw, {"update": {"channel": "stable", "installed-version": "7.20.1",
                                                 "latest-version": "7.24.5"}}, [])
        c = _login(app)
        d = c.get(f"/api/admin/tenants/{tid}/devices").json()[0]
        assert d["update_available"] and d["latest_version"] == "7.24.5" and d["update_channel"] == "stable"
    finally:
        drop_db(name)


def test_site_clients_endpoint():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        inventory.store(db, tid, gw, {
            "interfaces": [{"name": "ether1", "type": "ether", "mac-address": "AA:00:00:00:00:01"}],
            "bridge_hosts": [{"mac-address": "11:11:11:11:11:11", "on-interface": "ether3", "vid": "10", "local": "false"}],
            "dhcp_leases": [{"mac-address": "11:11:11:11:11:11", "address": "10.0.10.5", "host-name": "pc-ucetni"}]}, [])
        c = _login(app)
        r = c.get(f"/api/admin/tenants/{tid}/sites/{sid}/clients")
        assert r.status_code == 200
        assert r.json() == [{"mac": "11:11:11:11:11:11", "ip": "10.0.10.5", "hostname": "pc-ucetni", "device_id": gw,
                             "device": "gw", "port": "ether3", "vlan": "10", "wifi": None, "dhcp_status": None,
                             "candidates": 1, "port_clients": 1, "unmanaged": False,
                             "first_seen": None, "last_seen": None, "online": True,
                         "vendor": r.json()[0]["vendor"], "note": "", "label": "", "icon": "", "logo": None,
                         "vendor_key": r.json()[0]["vendor_key"]}]
    finally:
        drop_db(name)


def test_upgrade_and_firmware_commands():
    from test_flow import _device_post

    from mtcontroller import alerts
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/devices/{gw}/commands"
        # available version not known yet
        r = c.post(url, json_body={"kind": "upgrade", "version": "7.20.5"})
        assert r.status_code == 400 and "není známá" in r.json()["detail"]
        inv = modern()
        inv["update"] = {"channel": "stable", "installed-version": "7.20.1", "latest-version": "7.20.5"}
        inventory.store(db, tid, gw, inv, [])
        devs = c.get(f"/api/admin/tenants/{tid}/devices").json()
        assert devs[0]["update_available"] and devs[0]["latest_version"] == "7.20.5"
        # the user must confirm exactly the version the device offers
        r = c.post(url, json_body={"kind": "upgrade", "version": "7.20.4"})
        assert r.status_code == 400 and "nabízí verzi 7.20.5" in r.json()["detail"]
        r = c.post(url, json_body={"kind": "upgrade", "version": "7.20.5"})
        assert r.status_code == 201, r.text
        cid = r.json()["command_id"]
        # a second update is not queued until the first one runs
        assert c.post(url, json_body={"kind": "firmware"}).status_code == 400

        r = _device_post(app, "/api/checkin", "key-GW1", {"version": "7.20.1 (stable)", "sstp": "up"})
        s = r.text
        assert "check-for-updates once" in s and '"7.20.5"' in s
        # the ack leaves before the install; install only when the version is not installed yet
        assert s.index("/tool fetch") < s.index("/system package update install")
        assert 'installed-version] != "7.20.5"' in s
        s.encode("ascii")
        _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-GW1")

        def upgrade_alerts():
            with operator_scope(db) as tx:
                return [a for a in alerts.conditions(tx) if a.kind == "upgrade_failed"]

        assert upgrade_alerts() == []  # deadline for download and restart
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET finished_at = now() - interval '20 minutes' WHERE id = %(c)s",
                       {"c": cid})
        found = upgrade_alerts()
        assert len(found) == 1 and "7.20.5" in found[0].message
        _device_post(app, "/api/checkin", "key-GW1", {"version": "7.20.5 (stable)", "sstp": "up"})
        assert upgrade_alerts() == []
        # RouterBOOT is queued right with the new version (the command checks by itself whether there is anything to update)
        with operator_scope(db) as tx:
            fw = tx.fetchone("SELECT id, params FROM device_command WHERE device_id = %(d)s AND kind = 'firmware'", {"d": gw})
        assert fw and fw["params"]["after_upgrade"] == cid
        r = c.post(url, json_body={"kind": "upgrade", "version": "7.24.2"})
        assert r.status_code == 400 and "čeká" in r.json()["detail"]
        _device_post(app, "/api/checkin", "key-GW1", {"version": "7.20.5 (stable)", "sstp": "up"})
        _device_post(app, f"/api/checkin/ack?id={fw['id']}&status=done", "key-GW1")

        # a version with a critical known issue is refused
        inv["update"] = {"channel": "stable", "installed-version": "7.20.5", "latest-version": "7.24.2"}
        inventory.store(db, tid, gw, inv, [])
        r = c.post(url, json_body={"kind": "upgrade", "version": "7.24.2"})
        assert r.status_code == 400 and "kritický" in r.json()["detail"]

        # RouterBOOT: restart only on a different version, after the ack
        r = c.post(url, json_body={"kind": "firmware"})
        assert r.status_code == 201
        s = _device_post(app, "/api/checkin", "key-GW1", {"sstp": "up"}).text
        assert "/system routerboard upgrade" in s
        assert s.index("/tool fetch") < s.index("/system reboot")
        with operator_scope(db) as tx:
            acts = [r["action"] for r in tx.fetchall("SELECT action FROM audit_log ORDER BY id")]
        assert "device.command.upgrade" in acts and "device.command.firmware" in acts
    finally:
        drop_db(name)


def test_site_wifi_endpoint():
    from test_wifi import INVS
    db, name, settings, box, app, tid, sid = _env()
    try:
        ap = _adopted(db, box, tid, sid, "AP1", "10.200.1.1", "ap-hala")
        inv = modern()
        inv.update(INVS["a1"])
        inventory.store(db, tid, ap, inv, [])
        c = _login(app)
        w = c.get(f"/api/admin/tenants/{tid}/sites/{sid}/wifi").json()
        assert w["summary"]["radios"] == 3 and w["summary"]["clients"] == 3
        assert w["caps"][0]["identity"] == "cap-kancl"
        # a foreign tenant sees nothing
        other = services.create_tenant(db, settings, "Jina")
        assert c.get(f"/api/admin/tenants/{other['id']}/sites/{sid}/wifi").json()["radios"] == []
    finally:
        drop_db(name)


def test_traffic_endpoint():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        with tenant_scope(db, tid) as tx:
            for k in range(4):  # 4 samples per 5 min, 1 MB/5 min extra RX, 2 MB TX
                tx.execute(
                    """INSERT INTO interface_sample (tenant_id, device_id, at, name, rx_bytes, tx_bytes)
                       VALUES (%(t)s, %(d)s, now() - make_interval(mins => %(m)s), 'ether1', %(rx)s, %(tx)s)""",
                    {"t": tid, "d": gw, "m": 140 - 5 * k, "rx": 1_000_000 * k, "tx": 2_000_000 * k})
                # the bridge carries the same traffic again – must not go into the device sum
                tx.execute(
                    """INSERT INTO interface_sample (tenant_id, device_id, at, name, rx_bytes, tx_bytes)
                       VALUES (%(t)s, %(d)s, now() - make_interval(mins => %(m)s), 'bridge', %(rx)s, %(tx)s)""",
                    {"t": tid, "d": gw, "m": 140 - 5 * k, "rx": 9_000_000 * k, "tx": 9_000_000 * k})
            # a counter reset (negative difference) must not show as a peak
            # (samples 2 h ago – the aggregation processes only finished hours)
            tx.execute("""INSERT INTO interface_sample (tenant_id, device_id, at, name, rx_bytes, tx_bytes)
                          VALUES (%(t)s, %(d)s, now() - interval '120 minutes', 'ether1', 5, 5)""",
                       {"t": tid, "d": gw})
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/devices/{gw}/traffic"
        r = c.get(base + "?interface=ether1&hours=6").json()
        r_port = r
        assert r["resolution"] == "5m" and len(r["points"]) == 3
        assert all(abs(p["rx"] - 1_000_000 * 8 / 300) < 100 and abs(p["tx"] - 2 * 1_000_000 * 8 / 300) < 100
                   for p in r["points"])
        inventory.rollup(db)
        r = c.get(base + "?interface=ether1&hours=168").json()
        # samples may lie across an hour boundary – the peak must be in at least one hour,
        # an hour with only a counter reset must not have a nonsensical value
        assert r["resolution"] == "1h" and any((p["rx_max"] or 0) > 0 for p in r["points"])
        assert all(p["rx_max"] is None or p["rx_max"] < 10**9 for p in r["points"])
        # without an interface = sum of physical ports (ether1 is physical)
        tot = c.get(base + "?hours=6").json()
        assert tot["interface"] == "*" and len(tot["points"]) == 3
        assert [p["rx"] for p in tot["points"]] == [p["rx"] for p in r_port["points"]]
        assert all("rx_err" in p and "tx_drop" in p for p in tot["points"])
    finally:
        drop_db(name)


def test_device_update_site_role_note():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        s2 = services.create_site(db, tid, "Brno")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/devices/{gw}"
        r = c.patch(url, json_body={"site_id": str(s2["id"]), "role": "gateway", "note": "rack 2, U14"})
        assert r.status_code == 200, r.text
        d = c.get(url).json()["device"]
        assert d["site_id"] == str(s2["id"]) and d["role"] == "gateway" and d["note"] == "rack 2, U14"
        # the device overview shows the identity and the note
        row = next(x for x in c.get(f"/api/admin/tenants/{tid}/devices").json() if x["id"] == gw)
        assert row["note"] == "rack 2, U14" and "identity" in row
        # site of a foreign tenant / non-existent, a disallowed field, control characters
        other = services.create_tenant(db, settings, "Jina")
        foreign = services.create_site(db, other["id"], "Cizi")
        assert c.patch(url, json_body={"site_id": str(foreign["id"])}).status_code == 404
        assert c.patch(url, json_body={"state": "adopted"}).status_code == 400
        assert c.patch(url, json_body={"tunnel_ip": "10.200.9.9"}).status_code == 400
        assert c.patch(url, json_body={"note": "a\x1bb"}).status_code == 400
        assert c.patch(url, json_body={"role": "router"}).status_code == 400
        # does not pass without CSRF
        token, c.csrf = c.csrf, None
        assert c.patch(url, json_body={"note": "x"}).status_code == 403
        c.csrf = token
        with operator_scope(db) as tx:
            a = tx.fetchall("SELECT before, after FROM audit_log WHERE action = 'device.update'")
        assert len(a) == 1 and a[0]["after"]["note"] == "rack 2, U14" and a[0]["before"]["role"] == "unknown"
    finally:
        drop_db(name)


def test_cli_device_check():
    from mtcontroller import cli
    from mtcontroller.rosapi import PinMismatch

    db, name, settings, box, app, tid, sid = _env()
    try:
        _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")

        class Api:
            def __init__(self, pin_fail=False):
                self.pin_fail, self.closed = pin_fail, False

            def get(self, path, **kw):
                if self.pin_fail:
                    raise PinMismatch(None, "otisk nesouhlasí")
                return {"/system/identity": {"name": "gw"}, "/system/resource": {"version": "7.20.1"},
                        "/interface/ethernet": [{"name": "ether1"}, {"name": "ether2"}],
                        "/system/package/update": {"channel": "stable"}}[path]

            def post(self, path, body):
                assert body["numbers"] == "ether1,ether2" and body["once"] == "true"
                return [{"name": "ether1", "rate": "1Gbps"}, {"name": "ether2", "status": "no-link"}]

            def close(self):
                self.closed = True

        orig, orig_tr = services.device_api, cli._tr
        cli._tr = lambda s: s  # the source texts (the language of the run is tested in test_cli_lang.py)
        out = []
        try:
            api = Api()
            services.device_api = lambda tx, b, dev, timeout=10.0: api
            assert cli.device_check(db, box, tid, "GW1", out=out.append) == 0 and api.closed
            text = "\n".join(out)
            assert "[OK] identita: gw" in text and "ether1=1Gbps, ether2=no-link" in text
            assert "pw-GW1" not in text  # the password is never printed
            out.clear()
            services.device_api = lambda tx, b, dev, timeout=10.0: Api(pin_fail=True)
            assert cli.device_check(db, box, tid, "GW1", out=out.append) == 1
            assert "[XX] otisk certifikátu" in "\n".join(out)
        finally:
            services.device_api, cli._tr = orig, orig_tr
    finally:
        drop_db(name)
