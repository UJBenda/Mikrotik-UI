"""Static DNS records on the gateway (dnsrec.py): validation, reconcile, network check, API and alerts."""
from __future__ import annotations

import pytest

from mtcontroller import dnsrec
from mtcontroller.services import ServiceError


def test_validate():
    ok = dnsrec.validate([{"name": "Server.Firma.local.", "type": "A", "value": "10.20.95.10", "note": "souborový"},
                          {"name": "tisk.firma.local", "type": "cname", "value": "server.firma.local"}])
    assert ok[0] == {"name": "server.firma.local", "type": "A", "value": "10.20.95.10", "note": "souborový"}
    assert ok[1]["type"] == "CNAME"
    for bad in ([{"name": "server", "value": "10.0.0.1"}], [{"name": "a.b", "value": "x"}],
                [{"name": "a.b", "type": "MX", "value": "c.d"}], [{"name": "a.b", "type": "CNAME", "value": "a.b"}],
                [{"name": "a.b", "value": "10.0.0.1"}, {"name": "a.b", "value": "10.0.0.2"}],
                [{"name": "a.b", "value": "10.0.0.1"}, {"name": "a.b", "type": "CNAME", "value": "c.d"}],
                [{"name": 'a".b', "value": "10.0.0.1"}]):
        with pytest.raises(ServiceError):
            dnsrec.validate(bad)


def test_reconcile():
    want = [{"name": "server.firma.local", "type": "A", "value": "10.20.95.10"},
            {"name": "tisk.firma.local", "type": "CNAME", "value": "server.firma.local"},
            {"name": "nas.firma.local", "type": "A", "value": "10.20.95.12"}]
    assert dnsrec.reconcile({}, want) == ([], [])                         # without an inventory nothing
    inv = {"dns_static": [
        {"name": "nas.firma.local", "address": "10.20.95.12", "comment": "ruční"},                  # adopt
        {"name": "stary.firma.local", "address": "10.0.0.9", "comment": "mtc-dns"},                 # odebrat
        {"name": "server.firma.local", "address": "10.20.95.9", "comment": "mtc-dns"},              # change
        {"name": "router.lan", "address": "192.168.88.1", "comment": ""},                           # nechat
        {"name": "dyn.lan", "address": "10.0.0.5", "dynamic": "true"}]}
    pairs, ch = dnsrec.reconcile(inv, want)
    a = "\n".join(p[0] for p in pairs)
    assert '/ip dns static add name="tisk.firma.local" type=CNAME cname="server.firma.local" comment="mtc-dns"' in a
    assert ('set [find where name="nas.firma.local" and type=A and address="10.20.95.12" and comment!="mtc-dns"] '
            'comment="mtc-dns"') in a
    assert 'remove [find comment="mtc-dns" name="stary.firma.local" type=A]' in a
    assert 'add name="server.firma.local" type=A address="10.20.95.10"' in a
    assert "router.lan" not in a and "dyn.lan" not in a and len(ch) == 4
    for x, r in pairs:
        (x + r).encode("ascii")
    # revert of the change restores the old value
    assert any('address="10.20.95.9"' in r for _x, r in pairs)
    # done = nothing
    done = {"dns_static": [{"name": w["name"], "type": w["type"], "address": w["value"] if w["type"] == "A" else "",
                            "cname": w["value"] if w["type"] == "CNAME" else "", "comment": "mtc-dns"} for w in want]}
    assert dnsrec.reconcile(done, want) == ([], [])


def test_classify():
    assert dnsrec._classify(["10.20.90.1"], "10.20.90.1") == "ok"
    assert dnsrec._classify(["8.8.8.8", "1.1.1.1"], "10.20.90.1") == "public"
    assert dnsrec._classify(["10.20.95.5"], "10.20.90.1") == "other"
    assert dnsrec._classify([], "10.20.90.1") == "none"


def test_api_and_alerts():
    from helpers import drop_db
    from test_flow import _login
    from test_vpn import _setup

    from mtcontroller import alerts, inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/dns"
        v = c.get(B).json()
        assert v["editable"] and v["records"] == [] and v["check"]["rows"]
        assert c.put(B, json_body={"records": [{"name": "bad", "value": "1.2.3.4"}]}).status_code == 400
        r = c.put(B, json_body={"records": [{"name": "server.firma.local", "value": "10.10.0.5", "note": "souborový server"}]})
        assert r.status_code == 200, r.text
        # records are in the gateway model; the plan is created once the gateway reports dns_static
        with operator_scope(db) as tx:
            inv = inventory.load(tx, gw)
        inv["dns_static"] = [{"name": "router.lan", "address": "192.168.88.1"}]
        inventory.store(db, tid, gw, inv, [])
        r = c.put(B, json_body={"records": [{"name": "server.firma.local", "value": "10.10.0.5"}]})
        pid = (r.json()["apply"]["devices"][0] or {}).get("plan_id")
        with operator_scope(db) as tx:
            script = tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": pid})["script"]
        assert 'ip dns static add name="server.firma.local" type=A address="10.10.0.5" comment="mtc-dns"' in script
        v = c.get(B).json()
        assert v["manual"] == [{"name": "router.lan", "type": "A", "value": "192.168.88.1", "comment": "", "disabled": False}]
        # check: a network with DNS elsewhere than on the gateway → alert, confirming the intent clears it
        rows = v["check"]["rows"]
        nets = inv.get("dhcp_networks") or []
        assert rows and nets, (rows, nets)
        if rows and nets:
            net = rows[0]
            for n in nets:
                if str(n.get("address")) == net["network"]:
                    n["dns-server"] = "8.8.8.8"
            inventory.store(db, tid, gw, inv, [])
            with operator_scope(db) as tx:
                kinds = [a for a in alerts.conditions(tx) if a.kind == "dns_mismatch" and a.subject == net["key"]]
            assert kinds, net
            assert c.patch(B, json_body={"ack": net["key"], "value": "8.8.8.8"}).status_code == 200
            with operator_scope(db) as tx:
                assert not [a for a in alerts.conditions(tx) if a.kind == "dns_mismatch" and a.subject == net["key"]]
        assert c.patch(B, json_body={"alert": False}).json()["alert"] is False
        with operator_scope(db) as tx:
            assert not [a for a in alerts.conditions(tx) if a.kind == "dns_mismatch"]
            n = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action LIKE 'dns.%%'")["n"]
        assert n >= 3
    finally:
        drop_db(name)
