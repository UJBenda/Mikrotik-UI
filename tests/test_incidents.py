"""Incidents: merging outages by topology, cause by the port above, one notification."""

import json
import tempfile
from pathlib import Path

import pytest

from mtcontroller import alerts, incidents, notify
from mtcontroller.config import NotifyTarget
from mtcontroller.db import operator_scope, tenant_scope
from mtcontroller.services import ServiceError

N = lambda i, parent=None, port=None, label=None: {"id": i, "parent": parent, "parent_port": port, "label": label or i}  # noqa: E731
TREE = [N("gw"), N("sw1", "gw", "ether2"), N("sw2", "gw", "sfp1"), N("ap1", "sw1", "ether5"),
        N("ap2", "sw2", "ether3"), N("sw3", "sw2", "ether4"), N("ap3", "sw3", "ether1")]


def test_plan_groups_by_topmost_offline_device():
    # the whole branch under sw2: cause sw2, consequences sorted from the cause down
    assert incidents.plan(TREE, {"sw2", "ap2", "sw3", "ap3"}) == [{"root": "sw2", "effects": ["ap2", "sw3", "ap3"]}]
    # a lone outage is not an incident; two unrelated devices neither
    assert incidents.plan(TREE, {"ap1"}) == [] and incidents.plan(TREE, {"ap1", "ap2"}) == []
    # a reachable device among the unreachable ones → two separate causes, an incident only for the one with a consequence
    assert incidents.plan(TREE, {"sw2", "ap2", "ap3"}) == [{"root": "sw2", "effects": ["ap2"]}]
    # the gateway goes down: the cause is the root
    g = incidents.plan(TREE, {n["id"] for n in TREE})
    assert len(g) == 1 and g[0]["root"] == "gw" and len(g[0]["effects"]) == 6
    # a device outside the map and a cycle in the data break nothing
    assert incidents.plan(TREE, {"sw2", "ap2", "neznamy"}) == [{"root": "sw2", "effects": ["ap2"]}]
    loop = [N("a", "b"), N("b", "a")]
    assert len(incidents.plan(loop, {"a", "b"})) == 1


def test_cause_and_description():
    assert incidents.cause_of(N("gw"), None, None) == "gateway"
    assert incidents.cause_of(TREE[2], TREE[0], False) == "link_down"
    assert incidents.cause_of(TREE[2], TREE[0], True) == "no_response"
    assert incidents.cause_of(TREE[2], TREE[0], None) == "unknown"
    assert incidents.cause_of(TREE[2], {"id": "h", "kind": "hub"}, True) == "unknown"
    title, msg = incidents.describe("link_down", "sw2", "gw", "sfp1", ["ap2", "sw3", "ap3"], 14)
    assert title == "sw2 je nedostupný a s ním 3 zařízení za ním"
    assert "port sfp1 na gw nemá linku" in msg and "ap2, sw3, ap3" in msg and "Klientů za nimi: 14." in msg
    assert "linku má" in incidents.describe("no_response", "sw2", "gw", "sfp1", ["ap2"], 0)[1]
    assert incidents.describe("gateway", "gw", None, None, ["a"], 0)[0].startswith("Lokalita je nedostupná")
    many = incidents.describe("unknown", "x", "y", "p", [f"d{i}" for i in range(9)], 0)[1]
    assert "d5 (+3)" in many and "d6" not in many


def test_settings_validation():
    assert incidents.settings(None) == incidents.DEFAULTS
    assert incidents.settings({"wait_s": 30, "merge": False, "remind_h": 999, "x": 1})["wait_s"] == 30
    assert incidents.settings({"remind_h": 999})["remind_h"] == 0
    assert incidents.clean({"wait_s": 90, "merge": True}) == {} and incidents.clean({"wait_s": 0, "effects": True}) == {"wait_s": 0, "effects": True}
    for bad in ({"wait_s": 601}, {"wait_s": "5"}, {"merge": 1}, {"neco": True}, [1]):
        with pytest.raises(ServiceError):
            incidents.clean(bad)


MAC = {"gw": "AA:00:00:00:00:0", "sw": "BB:00:00:00:00:0", "ap1": "C1:00:00:00:00:0", "ap2": "C2:00:00:00:00:0", "ap9": "C9:00:00:00:00:0"}
PORTS = {"gw": ["sfp1", "ether9"], "sw": ["sfp1", "ether5", "ether6"], "ap1": ["ether1"], "ap2": ["ether1"], "ap9": ["ether1"]}
# (device, port) → the neighbour behind it and its port
LINKS = [("gw", "sfp1", "sw", "sfp1"), ("gw", "ether9", "ap9", "ether1"), ("sw", "ether5", "ap1", "ether1"), ("sw", "ether6", "ap2", "ether1")]


def _ifaces(dev, down=()):
    return [{"name": p, "type": "ether", "mac-address": MAC[dev] + str(i), "running": "false" if p in down else "true", "disabled": "false"}
            for i, p in enumerate(PORTS[dev], 1)]


def _put(tx, tid, did, section, data):
    tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                  ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
               {"t": str(tid), "d": str(did), "s": section, "v": data})


def _site(db, box, tid, sid):
    """gw ← sw ← ap1, ap2 and a separate ap9 under gw; the map comes from neighbours in the inventory."""
    from test_modules import _adopted
    ids = {n: _adopted(db, box, tid, sid, n.upper(), f"10.200.1.{i}", n) for i, n in enumerate(("gw", "sw", "ap1", "ap2", "ap9"), 1)}
    mac = lambda dev, port: MAC[dev] + str(PORTS[dev].index(port) + 1)  # noqa: E731
    with operator_scope(db) as tx:
        tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": str(ids["gw"])})
        for n in ids:
            nb = [{"interface": p, "mac-address": mac(o, q), "identity": o.upper()} for a, p, o, q in LINKS if a == n]
            nb += [{"interface": q, "mac-address": mac(a, p), "identity": a.upper()} for a, p, o, q in LINKS if o == n]
            _put(tx, tid, ids[n], "interfaces", _ifaces(n))
            _put(tx, tid, ids[n], "neighbors", nb)
    return ids


def _offline(db, ids, names, on=False):
    with operator_scope(db) as tx:
        for n in names:
            tx.execute("UPDATE device SET state = %(s)s WHERE id = %(i)s", {"s": "adopted" if on else "offline", "i": str(ids[n])})


def test_incident_lifecycle_and_single_notification():
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _env

    db, name, settings, box, app, tid, sid = _env()
    try:
        ids = _site(db, box, tid, sid)
        tmp = Path(tempfile.mkdtemp())
        (tmp / "s").write_text("tajne")
        object.__setattr__(settings, "notify", [NotifyTarget(name="w", kind="json", url="https://hook.test/x", secret_file=tmp / "s", min_severity="info")])
        sent = []
        post = lambda url, body, headers: sent.append(json.loads(body))  # noqa: E731
        _offline(db, ids, ("sw", "ap1", "ap2", "ap9"))
        alerts.reconcile(db)
        assert incidents.reconcile(db) == (1, 0)
        with operator_scope(db) as tx:
            inc = tx.fetchone("SELECT * FROM incident")
            roles = {str(r["device_id"]): (r["incident_role"], r["incident_id"]) for r in tx.fetchall("SELECT device_id, incident_role, incident_id FROM alert WHERE kind = 'offline'")}
        assert str(inc["root_device_id"]) == ids["sw"] and inc["cause"] == "unknown" and "sw je nedostupný a s ním 2 zařízení" in inc["title"]
        assert roles[ids["sw"]] == ("root", inc["id"]) and roles[ids["ap1"]][0] == "effect" and roles[ids["ap9"]] == (None, None)
        # waiting for correlation: nothing is sent at once (not even the lone ap9)
        assert notify.deliver(db, settings, post=post) == 0 and sent == []
        with operator_scope(db) as tx:
            tx.execute("UPDATE incident SET opened_at = now() - interval '5 minutes'")
            tx.execute("UPDATE alert SET opened_at = now() - interval '5 minutes'")
        # after waiting: one message per incident + one for the unrelated ap9, nothing separately for consequences or the cause
        assert notify.deliver(db, settings, post=post) == 2
        texts = sorted(m["text"] for m in sent)
        assert len(texts) == 2 and any("sw je nedostupný a s ním 2 zařízení" in t and "ap1, ap2" in t for t in texts)
        assert any("ap9" in t and "offline" in t for t in texts)
        assert [m["alert"]["kind"] for m in sent if "s ním" in m["text"]] == ["incident"]
        assert notify.deliver(db, settings, post=post) == 0
        # a second run creates nothing; the interface sees the incident with members and alerts with the link
        assert incidents.reconcile(db) == (0, 0)
        c = _login(app)
        T = f"/api/admin/tenants/{tid}"
        lst = c.get(T + "/incidents").json()
        assert len(lst) == 1 and len(lst[0]["members"]) == 3 and lst[0]["detail"]["parent"]["port"] == "sfp1"
        assert {m["role"] for m in lst[0]["detail"]["members"]} == {"root", "effect"}
        al = {a["identity"]: a for a in c.get(T + "/alerts").json() if a["kind"] == "offline"}
        assert al["ap1"]["incident_id"] == lst[0]["id"] and al["ap9"]["incident_id"] is None
        # acknowledging the incident also acknowledges its alerts and writes the audit
        assert c.post(T + f"/incidents/{lst[0]['id']}/ack").status_code == 200
        assert c.post(T + f"/incidents/{lst[0]['id']}/ack").status_code == 404
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM alert WHERE incident_id IS NOT NULL AND acknowledged_at IS NULL")["n"] == 0
            assert "incident.ack" in [r["action"] for r in tx.fetchall("SELECT action FROM audit_log")]
        # the cause and one consequence come back, ap2 stays down → the incident ends, ap2 is reported separately
        sent.clear()
        _offline(db, ids, ("sw", "ap1"), on=True)
        alerts.reconcile(db)
        assert incidents.reconcile(db) == (0, 1)
        with operator_scope(db) as tx:
            inc = tx.fetchone("SELECT resolved_at, resolution FROM incident")
            ap2 = tx.fetchone("SELECT incident_id, notified_open, incident_quiet FROM alert WHERE device_id = %(d)s AND resolved_at IS NULL", {"d": str(ids["ap2"])})
        assert inc["resolved_at"] and "Vrátilo se 2 z 3" in inc["resolution"] and "ap2" in inc["resolution"]
        assert ap2 == {"incident_id": None, "notified_open": False, "incident_quiet": False}
        assert notify.deliver(db, settings, post=post) == 2
        assert any(m["resolved"] and "vyřešeno" in m["text"] and "Vrátilo se 2 z 3" in m["text"] for m in sent)
        assert any(not m["resolved"] and "ap2" in m["text"] for m in sent)
        assert len(c.get(T + "/incidents").json()) == 0 and len(c.get(T + "/incidents?all=1").json()) == 1
    finally:
        drop_db(name)


def test_port_state_decides_cause_and_settings_api():
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _env

    db, name, settings, box, app, tid, sid = _env()
    try:
        ids = _site(db, box, tid, sid)
        _offline(db, ids, ("sw", "ap1", "ap2"))
        alerts.reconcile(db)
        with operator_scope(db) as tx:
            tx.execute("UPDATE alert SET opened_at = now() - interval '10 minutes'")
            # the gateway read ports only after the outage began: sfp1 has no link
            _put(tx, tid, ids["gw"], "interfaces", _ifaces("gw", down=("sfp1",)))
            tx.execute("UPDATE device SET inventory_at = now() WHERE id = %(d)s", {"d": str(ids["gw"])})
        incidents.reconcile(db)
        with operator_scope(db) as tx:
            inc = tx.fetchone("SELECT cause, message FROM incident")
        assert inc["cause"] == "link_down" and "port sfp1 na gw nemá linku" in inc["message"]
        with operator_scope(db) as tx:
            _put(tx, tid, ids["gw"], "interfaces", _ifaces("gw"))
        incidents.reconcile(db)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT cause FROM incident")["cause"] == "no_response"
        # settings: disabling merging closes the incident and releases the alerts
        c = _login(app)
        U = f"/api/admin/tenants/{tid}/sites/{sid}/incident-conf"
        assert c.get(U).json()["settings"] == incidents.DEFAULTS
        assert c.put(U, json_body={"wait_s": 9999}).status_code == 400
        r = c.put(U, json_body={"merge": False, "wait_s": 30})
        assert r.status_code == 200 and r.json()["settings"]["merge"] is False and r.json()["settings"]["wait_s"] == 30
        assert incidents.reconcile(db) == (0, 1)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM alert WHERE incident_id IS NOT NULL AND resolved_at IS NULL")["n"] == 0
            assert "site.incident_conf" in [r["action"] for r in tx.fetchall("SELECT action FROM audit_log")]
        # another tenant does not see incidents
        with operator_scope(db) as tx:
            other = tx.fetchone("INSERT INTO tenant (name, tunnel_block) VALUES ('Jiny', '10.200.77.0/24') RETURNING id")["id"]
        with tenant_scope(db, other) as tx:
            assert tx.fetchall("SELECT id FROM incident") == []
    finally:
        drop_db(name)
