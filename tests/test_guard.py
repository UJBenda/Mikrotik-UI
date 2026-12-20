"""The safeguard of a change also watches the devices behind the changed one (B9, guard.py)."""
import re

from helpers import drop_db, make_managed
from test_flow import _login
from test_modules import _adopted
from test_portcfg import _device_post, _setup, _status

from mtcontroller import alerts, guard, plans
from mtcontroller.db import operator_scope


def _behind(db, box, tid, sw):
    """An AP below the switch in the settled map."""
    with operator_scope(db) as tx:
        sid = str(tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": sw})["site_id"])
    ap = _adopted(db, box, tid, sid, "AP1", "10.200.1.3", "ap-sklad")
    with operator_scope(db) as tx:
        for d, par, pp in ((sw, None, None), (ap, sw, "ether5")):
            tx.execute("""INSERT INTO infra_state (device_id, tenant_id, pinned, parent, parent_port)
                          VALUES (%(d)s, %(t)s, true, %(p)s, %(pp)s)""", {"d": d, "t": tid, "p": par, "pp": pp})
    return ap


def _apply(c, app, db, tid, sw, desired):
    res = plans.create_port_plan(db, tid, sw, "ether3", desired)
    r = c.post(f"/api/admin/tenants/{tid}/plans/{res['plan_id']}/approve")
    assert r.status_code == 200, r.text
    s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
    assert 'name="mtc-revert"' in s
    _device_post(app, f"/api/checkin/ack?id={r.json()['command_id']}&status=done", "key-SW1")
    assert _status(db, res["plan_id"]) == "confirming"
    return res["plan_id"], r.json()["command_id"]


def _shift(db, pid, ap, applied_ago, ap_seen_ago):
    """The change was applied `applied_ago` seconds ago; the AP reported last `ap_seen_ago` seconds ago."""
    with operator_scope(db) as tx:
        tx.execute("""UPDATE config_plan SET finished_at = now() - make_interval(secs => %(a)s) WHERE id = %(i)s""",
                   {"a": applied_ago, "i": pid})
        tx.execute("""UPDATE device_command SET sent_at = now() - make_interval(secs => %(a)s)
                      WHERE id = (SELECT command_id FROM config_plan WHERE id = %(i)s)""", {"a": applied_ago + 5, "i": pid})
        tx.execute("UPDATE device SET last_checkin_at = now() - make_interval(secs => %(a)s) WHERE id = %(d)s",
                   {"a": ap_seen_ago, "d": ap})


def _guard(db, pid):
    with operator_scope(db) as tx:
        return tx.fetchone("SELECT guard FROM config_plan WHERE id = %(i)s", {"i": pid})["guard"]


def test_confirmation_waits_for_the_devices_behind():
    db, name, settings, box, app, tid, sw = _setup()
    try:
        c = _login(app)
        make_managed(db, sw)
        ap = _behind(db, box, tid, sw)
        pid, cid = _apply(c, app, db, tid, sw, {"pvid": 10, "edge": "yes"})
        # the switch is back, the AP behind it has not reported since the change: not confirmed yet
        _shift(db, pid, ap, applied_ago=20, ap_seen_ago=50)
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert "mtc-confirm" not in s and _status(db, pid) == "confirming"
        g = _guard(db, pid)
        assert g["state"] == "wait" and g["watched"] == 1 and g["missing"][0]["name"] == "ap-sklad", g
        with operator_scope(db) as tx:
            from mtcontroller import services

            assert services.kick_needed(tx, sw) is False        # a waiting confirmation is not hurried
        # the AP reports → the next report of the switch confirms
        _shift(db, pid, ap, applied_ago=70, ap_seen_ago=5)
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert 'scheduler remove [find name="mtc-confirm"]' in s
        ccid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _device_post(app, f"/api/checkin/ack?id={ccid}&status=done", "key-SW1")
        assert _status(db, pid) == "applied" and _guard(db, pid)["state"] == "ok"
    finally:
        drop_db(name)


def test_silent_device_behind_means_no_confirmation_and_a_revert():
    db, name, settings, box, app, tid, sw = _setup()
    try:
        c = _login(app)
        make_managed(db, sw)
        ap = _behind(db, box, tid, sw)
        pid, cid = _apply(c, app, db, tid, sw, {"pvid": 10})
        # 200 s after the change the AP is still silent (it reported 230 s ago, before the change)
        _shift(db, pid, ap, applied_ago=200, ap_seen_ago=230)
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert "mtc-confirm" not in s and _status(db, pid) == "confirming"
        assert _guard(db, pid)["state"] == "hold"
        _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"})          # the audit is written once
        with operator_scope(db) as tx:
            au = tx.fetchall("SELECT after FROM audit_log WHERE action = 'plan.guard_hold'")
        assert len(au) == 1 and au[0]["after"] == {"plan_id": pid, "missing": ["ap-sklad"]}
        st = c.get(f"/api/admin/tenants/{tid}/plans/status?ids={pid}").json()[0]
        assert st["guard_note"] == "po změně se přestala hlásit zařízení za ním: ap-sklad", st
        # the device reverts by itself when its deadline runs out
        assert _device_post(app, f"/api/checkin/ack?id={cid}&status=reverted", "key-SW1").text == "ok\n"
        assert _status(db, pid) == "rolled_back"
        with operator_scope(db) as tx:
            al = [a for a in alerts.conditions(tx) if a.kind == "change_rolled_back"]
        assert al and "přestala hlásit zařízení za ním: ap-sklad" in al[0].message, al
        log = c.get(f"/api/admin/tenants/{tid}/devices/{sw}/changes").json()
        assert any(i.get("guard_note") for i in log["items"]), log
    finally:
        drop_db(name)


def test_devices_that_were_offline_or_restarting_are_not_watched():
    db, name, settings, box, app, tid, sw = _setup()
    try:
        c = _login(app)
        make_managed(db, sw)
        ap = _behind(db, box, tid, sw)
        pid, cid = _apply(c, app, db, tid, sw, {"pvid": 10})
        # the AP was offline long before the change: it says nothing about it → confirmed as before
        _shift(db, pid, ap, applied_ago=30, ap_seen_ago=900)
        with operator_scope(db) as tx:
            assert guard.verdict(tx, sw, pid) == {"state": "ok", "watched": 0, "missing": []}
        # the AP is being updated right now (a restart window): not watched either
        _shift(db, pid, ap, applied_ago=200, ap_seen_ago=230)
        with operator_scope(db) as tx:
            assert guard.verdict(tx, sw, pid)["state"] == "hold"
            tx.execute("""INSERT INTO device_command (tenant_id, device_id, kind, params, status, sent_at)
                          VALUES (%(t)s, %(d)s, 'reboot', '{}', 'done', now() - interval '1 minute')""", {"t": tid, "d": ap})
            assert guard.verdict(tx, sw, pid) == {"state": "ok", "watched": 0, "missing": []}
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert 'scheduler remove [find name="mtc-confirm"]' in s
        assert guard.note(None) == "" and guard.note({"state": "wait", "missing": [{"name": "x"}]}) == ""
    finally:
        drop_db(name)
