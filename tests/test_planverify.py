"""Kontrola v konfiguraci po změně (planverify): potvrzení zařízení nestačí, po plné inventuře se plán spočítá znovu."""
import copy
import datetime as dt
import re

from helpers import drop_db
from test_flow import _device_post, _login
from test_portcfg import INV, _setup

from mtcontroller import alerts, changelog, inventory, planverify
from mtcontroller.db import operator_scope, tenant_scope


def _apply(app, c, base, port, desired):
    r = c.post(base + f"/ports/{port}/plan", json_body={"desired": desired, "apply": True})
    assert r.status_code == 201, r.text
    pid, cid = r.json()["plan_id"], r.json()["command_id"]
    _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"})
    _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-SW1")
    s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
    ccid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
    _device_post(app, f"/api/checkin/ack?id={ccid}&status=done", "key-SW1")
    return pid


def _plan(db, pid):
    with operator_scope(db) as tx:
        return tx.fetchone("""SELECT status::text AS status, verify, verify_status, verify_detail
                              FROM config_plan WHERE id = %(i)s""", {"i": pid})


def _fresh_inventory(db, tid, sw, inv):
    """Plná inventura načtená až po aplikaci (SETTLE)."""
    inventory.store(db, tid, sw, inv, [])
    with operator_scope(db) as tx:
        tx.execute("UPDATE device SET inventory_full_at = now() + interval '2 minutes' WHERE id = %(d)s", {"d": sw})


def test_change_verified_or_not_applied():
    db, name, settings, box, app, tid, sw = _setup()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/devices/{sw}"
        assert c.post(base + "/modules", json_body={"module": "ports", "mode": "manage"}).status_code == 200
        pid = _apply(app, c, base, "ether3", {"pvid": 10})
        p = _plan(db, pid)
        assert p["status"] == "applied" and p["verify_status"] == "pending" and p["verify"]["k"] == "port"
        now = dt.datetime.now(dt.timezone.utc)
        # inventura ještě nepřišla: po SETTLE se vynutí plná inventura (inventory_full_at = NULL), výsledek čeká
        assert planverify.run(db, now) == 0
        assert planverify.run(db, now + dt.timedelta(minutes=2)) == 0
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT inventory_full_at FROM device WHERE id = %(d)s", {"d": sw})["inventory_full_at"] is None
        # konfigurace změnu opravdu má → ověřeno
        inv = copy.deepcopy(INV)
        next(b for b in inv["bridge_ports"] if b["interface"] == "ether3")["pvid"] = "10"
        _fresh_inventory(db, tid, sw, inv)
        assert planverify.run(db, now + dt.timedelta(minutes=3)) == 1
        assert _plan(db, pid)["verify_status"] == "ok"

        # druhá změna: zařízení potvrdí, ale konfigurace zůstane stará → neprojevila se, alert, audit, historie
        pid2 = _apply(app, c, base, "ether4", {"pvid": 10})
        _fresh_inventory(db, tid, sw, inv)
        assert planverify.run(db, now + dt.timedelta(minutes=3)) == 1
        p2 = _plan(db, pid2)
        assert p2["verify_status"] == "failed" and p2["verify_detail"]["changes"]
        with tenant_scope(db, tid) as tx:
            kinds = {(a.kind, a.subject) for a in alerts.conditions(tx)}
            assert ("change_not_applied", str(pid2)) in kinds and ("change_not_applied", str(pid)) not in kinds
            items = {i["key"]: i for i in changelog.listing(tx, sw)["items"]}
            assert items[f"p{pid}"]["verify"] == "ok"
            assert items[f"p{pid2}"]["verify"] == "failed" and items[f"p{pid2}"]["verify_left"]
        with operator_scope(db) as tx:
            acts = [r["action"] for r in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'plan.verif%%' ORDER BY id")]
        assert acts == ["plan.verified", "plan.verify_failed"]

        # bez inventury do 30 min → neověřeno
        pid3 = _apply(app, c, base, "ether2", {"pvid": 10})
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET inventory_full_at = now() - interval '1 hour' WHERE id = %(d)s", {"d": sw})
        assert planverify.run(db, now + dt.timedelta(minutes=40)) == 1
        assert _plan(db, pid3)["verify_status"] == "unverified"
    finally:
        drop_db(name)


def test_remaining_specs():
    """Každý druh kontroly spočítá zbytek ze stejného požadovaného stavu; neznámý druh se neověřuje."""
    inv = copy.deepcopy(INV)
    assert planverify.remaining(planverify.spec_port("ether3", {"pvid": 1}, None), inv) == []
    assert planverify.remaining(planverify.spec_port("ether3", {"pvid": 10}, None), inv)
    assert planverify.remaining(planverify.spec_ports({"ether3": {"pvid": 10}}, None), inv)
    left = planverify.remaining(planverify.spec_port("ether99", {"pvid": 10}, None), inv)
    assert left and "nejde znovu spočítat" in left[0]["after"]
    assert planverify.remaining(planverify.spec_hardening(["www"]), {"hardening": [{"code": "www"}]})
    assert planverify.remaining(planverify.spec_hardening(["www"]), {"hardening": []}) == []
    assert planverify.remaining({"k": "neznamy"}, inv) == []
