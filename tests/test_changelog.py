"""Configuration change history: reading /system/history, grouping, indicator, list per device."""
from __future__ import annotations

from mtcontroller import changelog, inventory
from mtcontroller.db import operator_scope, tenant_scope
from helpers import drop_db
from test_flow import _login
from test_modules import _adopted, _env

CLOCK = {"date": "2026-11-30", "time": "12:00:00"}
NOW = 1_800_000_000.0


def _h(i, by, time, action="bridge port changed", **kw):
    return {".id": f"*{i:X}", "by": by, "time": f"2026-11-30 {time}", "action": action, **kw}


def test_parse_time_is_relative_to_device_clock_and_secrets_are_masked():
    rows = [_h(2, "admin", "11:59:00", redo='/user set admin password="tajne heslo"', undo="/user set admin password=stare"),
            _h(1, "mtc", "11:00:00"), {"by": "x"}, _h(3, "admin", "nesmysl")]
    got = changelog.parse_history(rows, CLOCK, NOW, "mtc")
    assert [e["rid"] for e in got] == [1, 2, 3]
    assert [round(NOW - e["at"]) for e in got] == [3600, 60, 0]            # without a readable time = the moment of reading
    assert (got[0]["mtc"], got[1]["mtc"]) == (True, False)
    assert got[1]["redo"] == "/user set admin password=***" and "stare" not in got[1]["undo"]
    old = changelog.parse_history([_h(1, "admin", "11:59:00") | {"time": "nov/30/2026 11:59:00"}], {"date": "nov/30/2026", "time": "12:00:00"}, NOW)
    assert round(NOW - old[0]["at"]) == 60                                  # older date format
    assert changelog.parse_history(None, None, NOW) == []


def test_fresh_and_group():
    e = changelog.parse_history([_h(1, "admin", "11:00:00"), _h(2, "admin", "11:02:00"), _h(3, "petr", "11:03:00"),
                                 _h(4, "admin", "11:04:00"), _h(5, "admin", "11:30:00")], CLOCK, NOW)
    assert [[x["rid"] for x in g] for g in changelog.group(e)] == [[1, 2], [3], [4], [5]]
    assert [x["rid"] for x in changelog.fresh(e, 3, NOW)] == [4, 5]
    assert changelog.fresh(e, 5, NOW) == []
    assert len(changelog.fresh(e, 90, NOW)) == 5                            # after a restart the device numbers from the start again
    assert len(changelog.fresh(e, None, NOW)) == 5 and changelog.fresh(e, None, NOW + 30 * 86400) == []


def test_origin_from_log_line():
    assert changelog.origin_of("winbox-3.41/tcp-msg(winbox):admin@192.168.93.20") == ("admin", "WinBox · 192.168.93.20")
    assert changelog.origin_of("ssh:admin@10.0.0.5") == ("admin", "SSH · 10.0.0.5")
    assert changelog.origin_of("rest-api:mtc@10.200.0.1") == ("mtc", "REST API · 10.200.0.1")
    assert changelog.origin_of("admin") == ("admin", "")


def test_history_becomes_changes_and_listing_merges_plans():
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "S1", "10.200.1.9", "sw")
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO device_log (tenant_id, device_id, severity, topics, message)
                          VALUES (%(t)s, %(d)s, 6, 'system,info', %(m)s)""",
                       {"t": tid, "d": sw, "m": "bridge changed by winbox-3.41/tcp-msg(winbox):admin@192.168.93.20 (/interface bridge set)"})
        import time
        clock = lambda: {"date": time.strftime("%Y-%m-%d"), "time": time.strftime("%H:%M:%S")}
        stamp = lambda ago: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - ago))
        hist = lambda rows: {"clock": clock(), "history": {"rows": rows, "api_user": "mtc"}}
        r1 = {".id": "*1", "by": "admin", "time": stamp(60), "action": "bridge changed",
              "redo": "/interface bridge set bridge protocol-mode=mstp", "undo": "/interface bridge set bridge protocol-mode=rstp"}
        r2 = {".id": "*2", "by": "admin", "time": stamp(30), "action": "user changed", "redo": "/user set admin password=nove"}
        r3 = {".id": "*3", "by": "mtc", "time": stamp(5), "action": "ip service changed"}
        inventory.store(db, tid, sw, hist([r2, r1]), [], full=False)
        inventory.store(db, tid, sw, hist([r3, r2, r1]), [], full=False)      # r1, r2 the controller has already seen
        with operator_scope(db) as tx:
            inv = inventory.load(tx, sw)
            rows = tx.fetchall("SELECT source, actor, origin, summary, n, commands FROM config_change ORDER BY id")
        assert inv["history_cursor"] == {"last": 3} and "history" not in inv
        assert [(r["source"], r["actor"], r["n"]) for r in rows] == [("outside", "admin", 2), ("api", "mtc", 1)]
        assert rows[0]["origin"] == "WinBox · 192.168.93.20" and rows[0]["summary"] == "bridge changed, user changed"
        assert "nove" not in str(rows[0]["commands"]) and {"op": "-", "text": "/interface bridge set bridge protocol-mode=rstp"} in rows[0]["commands"]
        # controller plan + a change found only from the backup (older than the history)
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, basis_sha, status,
                                                   approved_at, finished_at)
                          VALUES (%(t)s, %(d)s, 'ports', 'Port ether7: VLAN 1 → 30', '{}', %(s)s, repeat('0', 64), 'applied',
                                  now() - interval '3 days', now() - interval '3 days')""",
                       {"t": tid, "d": sw, "s": "/interface bridge port set [find interface=ether7] pvid=30\n\n/ppp secret set x password=abc\n"})
        c = _login(app)
        got = c.get(f"/api/admin/tenants/{tid}/devices/{sw}/changes").json()
        assert got["counts"] == {"all": 3, "controller": 1, "outside": 1, "auto": 1}
        assert [(i["source"], i["who"]) for i in got["items"]] == [("controller", "controller"), ("outside", "admin"), ("auto", "automatika")]
        plan = got["items"][2]
        assert plan["result"] == "applied" and plan["n"] == 2 and plan["commands"][1]["text"] == "/ppp secret set x password=***"
        only = c.get(f"/api/admin/tenants/{tid}/devices/{sw}/changes?src=outside&q=mstp").json()
        assert [i["key"][0] for i in only["items"]] == ["c"] and only["counts"]["all"] == 1
        other = c.get(f"/api/admin/tenants/{tid}/devices/00000000-0000-0000-0000-000000000000/changes")
        assert other.status_code == 404
    finally:
        drop_db(name)
