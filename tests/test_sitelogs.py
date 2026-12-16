"""Logs and diagnostics of the whole site: filters, counts, timeline, VLAN findings."""

from helpers import drop_db
from test_flow import _login
from test_modules import _adopted, _env

from mtcontroller import inventory
from mtcontroller.db import tenant_scope


def _log(db, tid, dev, minutes, sev, topics, msg):
    with tenant_scope(db, tid) as tx:
        tx.execute("""INSERT INTO device_log (tenant_id, device_id, at, severity, topics, message)
                      VALUES (%(t)s, %(d)s, now() - make_interval(mins => %(m)s), %(s)s, %(tp)s, %(msg)s)""",
                   {"t": tid, "d": dev, "m": minutes, "s": sev, "tp": topics, "msg": msg})


def test_site_logs_filters_facets_axis():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        _log(db, tid, gw, 5, 3, "system,error,critical", "login failure for user admin from 185.220.101.34 via winbox")
        _log(db, tid, gw, 6, 4, "interface,warning", "pppoe-out1: terminating - peer is not responding")
        _log(db, tid, sw, 7, 6, "dhcp,info", "dhcp-lan assigned 192.168.10.77 to A8:6E:84:D5:41:31")
        _log(db, tid, sw, 8, 4, "wireless,info", "4C:EB:42:1A:9F:03@wifi2: disconnected, signal strength too low")
        _log(db, tid, sw, 9, 6, "system,info", "ether7 link down")
        _log(db, tid, gw, 60 * 30, 3, "system,error", "stará chyba mimo okno počtů")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/logs"
        r = c.get(url).json()
        assert [x["message"][:5] for x in r["logs"]][:5] == ["login", "pppoe", "dhcp-", "4C:EB", "ether"]
        assert [x["grp"] for x in r["logs"]][:5] == ["login", "iface", "dhcp", "wifi", "iface"]
        assert [x["level"] for x in r["logs"]][:2] == ["err", "warn"] and r["logs"][0]["device"] == "gw"
        # counts for 24 h: an old error does not count
        assert r["facets"]["level"] == {"err": 1, "warn": 2, "info": 2} and r["facets"]["device"][gw] == 2
        assert {d["name"] for d in r["devices"]} == {"gw", "sw"}
        # filtry
        assert [x["device"] for x in c.get(url + f"?dev={sw}").json()["logs"]] == ["sw"] * 3
        assert len(c.get(url + "?lvl=err,warn").json()["logs"]) == 4
        assert [x["grp"] for x in c.get(url + "?grp=login").json()["logs"]] == ["login"]
        assert len(c.get(url + "?q=PPPOE").json()["logs"]) == 1
        assert c.get(url + "?q=100%25").json()["logs"] == []                      # % in the search is a character, not a wildcard
        first = r["logs"][0]["id"]
        assert r["logs"][1]["id"] in [x["id"] for x in c.get(url + f"?before={first}").json()["logs"]]
        assert len(c.get(url + "?until=" + "2000-01-01T00:00:00Z").json()["logs"]) == 0
        # axis: errors and warnings per day
        ax = c.get(url + "?axis=1&hours=24").json()
        assert len(ax["events"]) == 3 and ax["total"] == 5 and ax["events"][0]["sev"] == "critical"
        assert len(c.get(url + "?axis=1&hours=24&back=24").json()["events"]) == 1
        # another tenant gets nothing
        assert c.get(f"/api/admin/tenants/{tid}/sites/00000000-0000-0000-0000-000000000000/logs").status_code == 404
    finally:
        drop_db(name)


def test_site_diag_vlan_findings():
    from fixtures import legacy_per_vlan_bridges

    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        inventory.store(db, tid, sw, legacy_per_vlan_bridges(), [])
        c = _login(app)
        d = c.get(f"/api/admin/tenants/{tid}/sites/{sid}/diag").json()
        assert d["vlan"] and all(f["device"] == "sw" and f["text"] for f in d["vlan"])
    finally:
        drop_db(name)
