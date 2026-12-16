"""Groups (tags) of devices and clients: creation, members, site/customer scope, client monitoring."""
from __future__ import annotations

from helpers import drop_db
from mtcontroller import alerts, groups
from mtcontroller.db import operator_scope, tenant_scope
from test_flow import _login
from test_modules import _adopted, _env

MAC = "AC:CC:8E:11:22:33"


def test_groups_api_scope_and_members():
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "S1", "10.200.1.9", "sw")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/groups"
        assert c.get(url).json() == []
        g = c.post(url, json_body={"name": "  Kamery ", "members": [{"kind": "client", "ref": MAC.lower()}]}).json()
        assert (g["name"], g["site_id"], g["color"], g["watch"], g["clients"]) == ("Kamery", None, "blue", False, [MAC])
        local = c.post(url, json_body={"name": "Výroba", "site_id": sid, "color": "orange", "watch": True}).json()
        assert local["site_id"] == sid and local["watch"] is True
        # the name is unique regardless of case, also between the customer and site scope
        assert c.post(url, json_body={"name": "kamery", "site_id": sid}).status_code == 400
        assert c.post(url, json_body={"name": "VÝROBA"}).status_code == 400
        assert c.post(url, json_body={"name": ""}).status_code == 400
        assert c.post(url, json_body={"name": "X", "color": "pink"}).status_code == 400
        m = c.put(f"{url}/{local['id']}/members", json_body={"add": [{"kind": "device", "ref": sw}, {"kind": "client", "ref": MAC}]}).json()
        assert m["devices"] == [sw] and m["clients"] == [MAC]
        assert c.put(f"{url}/{local['id']}/members", json_body={"add": [{"kind": "client", "ref": "nesmysl"}]}).status_code == 400
        assert c.put(f"{url}/{local['id']}/members",
                     json_body={"add": [{"kind": "device", "ref": "00000000-0000-0000-0000-000000000001"}]}).status_code == 404
        m = c.put(f"{url}/{local['id']}/members", json_body={"remove": [{"kind": "device", "ref": sw}]}).json()
        assert m["devices"] == []
        up = c.put(f"{url}/{g['id']}", json_body={"name": "Kamery venku", "color": "red"}).json()
        assert (up["name"], up["color"], up["clients"]) == ("Kamery venku", "red", [MAC])
        assert c.put(f"{url}/{g['id']}", json_body={"name": "výroba"}).status_code == 400
        assert [x["name"] for x in c.get(url).json()] == ["Kamery venku", "Výroba"]
        assert c.delete(f"{url}/{g['id']}").json() == {"ok": True} and c.delete(f"{url}/{g['id']}").status_code == 404
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM grp_member")["n"] == 1          # members of a deleted group are gone
            acts = [r["action"] for r in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'group.%%' ORDER BY id")]
        assert acts.count("group.create") == 2 and "group.members" in acts and "group.update" in acts and acts[-1] == "group.delete"
    finally:
        drop_db(name)


def test_watched_group_alerts_on_silent_client():
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "S1", "10.200.1.9", "sw")
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, hostname, ip, device_id, device, port, last_seen)
                          VALUES (%(t)s, %(s)s, %(m)s, 'kamera-vrata', '192.168.30.14', %(d)s, 'sw', 'ether7', now() - interval '40 minutes'),
                                 (%(t)s, %(s)s, 'AC:CC:8E:11:22:44', 'kamera-dvur', NULL, %(d)s, 'sw', 'ether9', now())""",
                       {"t": tid, "s": sid, "m": MAC, "d": sw})
        g = groups.create(db, tid, "Kamery", members=[{"kind": "client", "ref": MAC}, {"kind": "client", "ref": "AC:CC:8E:11:22:44"}])
        with operator_scope(db) as tx:
            assert groups.alerts(tx) == []                                         # the group is not monitored
        groups.update(db, tid, g["id"], {"watch": True})
        with operator_scope(db) as tx:
            got = groups.alerts(tx)
        assert [(a["kind"], a["subject"], str(a["device_id"])) for a in got] == [("group_client_offline", MAC, sw)]
        assert got[0]["message"] == "kamera-vrata (skupina Kamery) se 40 min neozývá – naposledy na portu ether7, 192.168.30.14"
        alerts.reconcile(db)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM alert WHERE kind = 'group_client_offline' AND resolved_at IS NULL")["n"] == 1
            tx.execute("UPDATE client SET last_seen = now() WHERE mac = %(m)s", {"m": MAC})
        alerts.reconcile(db)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM alert WHERE kind = 'group_client_offline' AND resolved_at IS NULL")["n"] == 0
            tx.execute("UPDATE client SET last_seen = now() - interval '30 days' WHERE mac = %(m)s", {"m": MAC})
            assert groups.alerts(tx) == []                                         # a long retired unit is not reported
    finally:
        drop_db(name)
