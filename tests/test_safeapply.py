"""Holes in the safeguard of changes found by the December 2026 audit (K1, K2, K5, K6, V12)."""
import re

from helpers import drop_db, make_managed
from test_flow import _login
from test_guard import _apply, _behind, _shift
from test_portcfg import _device_post, _setup, _status
from test_routeros import OPTS, _balanced

from mtcontroller import guard, plans, routeros, services
from mtcontroller.db import operator_scope
from mtcontroller.worker import __main__ as worker


def _up(app):
    r = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"})
    assert r.status_code == 200, r.text
    return r.text


def _ack(app, cid, st):
    return _device_post(app, f"/api/checkin/ack?id={cid}&status={st}", "key-SW1").text


def _cmd(db, cid):
    with operator_scope(db) as tx:
        return tx.fetchone("SELECT status::text AS status, attempts, sent_at FROM device_command WHERE id = %(i)s", {"i": cid})


def _age(db, cid, secs):
    with operator_scope(db) as tx:
        tx.execute("UPDATE device_command SET sent_at = now() - make_interval(secs => %(s)s) WHERE id = %(i)s",
                   {"s": secs, "i": cid})


def _draft(c, db, tid, sw, port, desired):
    pid = plans.create_port_plan(db, tid, sw, port, desired)["plan_id"]
    r = c.post(f"/api/admin/tenants/{tid}/plans/{pid}/approve")
    assert r.status_code == 200, r.text
    return pid, r.json()["command_id"]


def _env():
    db, name, settings, box, app, tid, sw = _setup()
    c = _login(app)
    make_managed(db, sw)
    return db, name, box, app, tid, sw, c


def test_reverted_before_the_ack_does_not_block_the_device():
    """K1: the change cut the device off before `done`; it reverted and reports `reverted`."""
    db, name, box, app, tid, sw, c = _env()
    try:
        pid, cid = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        assert 'name="mtc-revert"' in _up(app)
        assert _ack(app, cid, "reverted") == "ok\n"
        assert _status(db, pid) == "rolled_back" and _cmd(db, cid)["status"] == "failed"
        _age(db, cid, 700)
        worker.requeue_stale(db)
        assert _cmd(db, cid)["status"] == "failed"
        assert "mtc-revert" not in _up(app)
        # a repeated report (the first answer was lost) is harmless
        assert _ack(app, cid, "reverted") == "ignored\n"
    finally:
        drop_db(name)


def test_change_with_a_revert_is_never_sent_twice():
    db, name, box, app, tid, sw, c = _env()
    try:
        pid, cid = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        _up(app)
        _age(db, cid, 700)
        worker.requeue_stale(db)
        assert _cmd(db, cid)["status"] == "failed" and _status(db, pid) == "failed"
        # the late report of the revert still counts
        assert _ack(app, cid, "reverted") == "ok\n" and _status(db, pid) == "rolled_back"
    finally:
        drop_db(name)


def test_undeliverable_command_does_not_block_the_queue():
    db, name, box, app, tid, sw, c = _env()
    try:
        pid, cid = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        with operator_scope(db) as tx:
            tx.execute("UPDATE config_plan SET status = 'rolled_back' WHERE id = %(i)s", {"i": pid})
            services.enqueue(tx, tid, sw, "reboot", {})
        assert "/system reboot" in _up(app)
        assert _cmd(db, cid)["status"] == "failed"
    finally:
        drop_db(name)


def test_guard_counts_devices_already_marked_offline():
    """K2: the silent device flips to offline after 5 minutes – before the revert – and must stay missing."""
    db, name, box, app, tid, sw, c = _env()
    try:
        ap = _behind(db, box, tid, sw)
        pid, cid = _apply(c, app, db, tid, sw, {"pvid": 10})
        _shift(db, pid, ap, applied_ago=295, ap_seen_ago=330)
        assert worker.mark_offline(db) == 1
        with operator_scope(db) as tx:
            v = guard.verdict(tx, sw, pid)
        assert v["state"] == "hold" and v["watched"] == 1, v
        # the map is rebuilt without the cut-off device: what was behind at delivery is still watched
        with operator_scope(db) as tx:
            tx.execute("UPDATE infra_state SET parent = NULL, parent_port = NULL WHERE device_id = %(d)s", {"d": ap})
        assert "mtc-confirm" not in _up(app)
        assert "mtc-confirm" not in _up(app) and _status(db, pid) == "confirming"
    finally:
        drop_db(name)


def test_confirmation_is_refused_when_the_revert_already_ran():
    """K5: the device refuses the confirmation; the plan is reverted, not applied."""
    assert routeros.CONFIRM_BODY.startswith(':if ([:len [/system scheduler find name="mtc-confirm"]] = 0) do={ :error')
    db, name, box, app, tid, sw, c = _env()
    try:
        pid, cid = _apply(c, app, db, tid, sw, {"pvid": 10})
        s = _up(app)
        ccid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _ack(app, ccid, "failed")
        assert _status(db, pid) == "rolled_back"
        # a confirmation sent again after a lost answer: the first one removed the timer = confirmed
        pid, cid = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        _up(app)
        _ack(app, cid, "done")
        ccid = int(re.search(r"ack\\\?id=(\d+)", _up(app)).group(1))
        _age(db, ccid, 700)
        worker.requeue_stale(db)
        assert "mtc-confirm" in _up(app) and _cmd(db, ccid)["attempts"] == 2
        _ack(app, ccid, "failed")
        assert _status(db, pid) == "applied"
    finally:
        drop_db(name)


def test_held_plan_does_not_stay_open_forever():
    db, name, box, app, tid, sw, c = _env()
    try:
        ap = _behind(db, box, tid, sw)
        pid, cid = _apply(c, app, db, tid, sw, {"pvid": 10})
        _shift(db, pid, ap, applied_ago=1200, ap_seen_ago=1230)
        with operator_scope(db) as tx:
            tx.execute("UPDATE config_plan SET confirm_deadline = now() - interval '15 minutes' WHERE id = %(i)s", {"i": pid})
        assert "mtc-confirm" not in _up(app)
        assert _status(db, pid) == "rolled_back"
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT 1 FROM audit_log WHERE action = 'plan.revert_assumed'")
    finally:
        drop_db(name)


def test_revert_report_is_repeated_until_it_gets_through():
    body = routeros.safe_apply_body("/interface bridge set bridge pvid=93", "/interface bridge set bridge pvid=1\n",
                                    "https://c.example/r", "k", OPTS, 5)
    assert body.isascii() and _balanced(body)
    assert 'mtc-reverted' in body and "run-count" in body
    assert 'scheduler remove [find name="mtc-reverted"]' in routeros.DEPROVISION_TAIL


def test_second_change_waits_for_the_first():
    """K6: nothing else is delivered while a change can still be reverted."""
    db, name, box, app, tid, sw, c = _env()
    try:
        p1, c1 = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        p2, c2 = _draft(c, db, tid, sw, "ether4", {"pvid": 10})
        assert 'name="mtc-revert"' in _up(app)
        assert "mtc-revert" not in _up(app) and _cmd(db, c2)["status"] == "queued"
        with operator_scope(db) as tx:
            assert services.kick_needed(tx, sw) is False
        _ack(app, c1, "done")
        s = _up(app)                                                    # the confirmation goes first
        assert 'log info "mtc: zmena potvrzena' in s and _cmd(db, c2)["status"] == "queued"
        assert "mtc-revert" not in _up(app)
        _ack(app, int(re.search(r"ack\\\?id=(\d+)", s).group(1)), "done")
        assert _status(db, p1) == "applied"
        assert "system script add name=\"mtc-revert\"" in _up(app)
        # a change that failed half-way is still going to be reverted by the device
        _ack(app, c2, "failed")
        assert _status(db, p2) == "failed"
        p3, c3 = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        assert "mtc-revert" not in _up(app)
        _ack(app, c2, "reverted")
        assert "system script add name=\"mtc-revert\"" in _up(app)
    finally:
        drop_db(name)


def test_older_reconcile_is_not_sent_over_a_newer_state():
    db, name, box, app, tid, sw, c = _env()
    try:
        p1, c1 = _draft(c, db, tid, sw, "ether3", {"pvid": 10})
        p2, c2 = _draft(c, db, tid, sw, "ether4", {"pvid": 10})
        with operator_scope(db) as tx:
            tx.execute("UPDATE config_plan SET module = 'switch' WHERE id IN (%(a)s, %(b)s)", {"a": p1, "b": p2})
        _up(app)
        _ack(app, c1, "done")
        _ack(app, int(re.search(r"ack\\\?id=(\d+)", _up(app)).group(1)), "done")
        assert "mtc-revert" not in _up(app)
        assert _status(db, p2) == "superseded" and _cmd(db, c2)["status"] == "cancelled"
    finally:
        drop_db(name)


def test_revert_of_a_property_used_by_the_selector():
    """V12: DHCP network – the address is in the selector and changes too: it has to go last."""
    _b, _a, src = routeros.guard_revert(
        '/ip dhcp-server network set [find address="10.2.0.0/24"] address="10.1.0.0/24" gateway="10.1.0.1" dns-server="1.1.1.1"\n')
    pos = [src.index(f"network set [find address=\"10.2.0.0/24\"] {k}=") for k in ("gateway", "dns-server", "address")]
    assert pos == sorted(pos), src


def test_revert_of_isolation_restores_the_rules():
    from mtcontroller import switchcfg
    from test_switchcfg import INTENT, _managed_inv

    inv = _managed_inv()
    rules = switchcfg.isolate_rules(["8.8.8.8"])
    inv["fw_filter"] = [{"chain": "output", "action": a, "comment": "mtc isolate"} | ({k: v} if k else {}) for k, v, a in rules]
    off = switchcfg.build(inv, INTENT, {}, model_name="CRS326", ntp={"upstream": ["192.168.88.10"]}, ntp_ctl=True)
    rv = [ln for ln in switchcfg.reconcile(inv, off)["revert"].splitlines() if "mtc isolate" in ln]
    assert "filter remove" in rv[0] and "filter remove" in rv[1]
    adds = rv[2:]
    assert not any("remove" in ln for ln in adds)
    assert adds[:-1] == [switchcfg._iso_line(*r) for r in rules], adds          # the drop stays last
    assert "/ipv6 firewall filter add" in adds[-1]


def test_removed_vpn_server_pattern_is_escaped():
    import inspect

    from mtcontroller import gwcfg

    assert '(-|$)"]' not in inspect.getsource(gwcfg)
