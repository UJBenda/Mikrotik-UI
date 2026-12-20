"""Dangerous changes (B7): red in the preview, never deployed automatically."""

import copy

from mtcontroller import danger, switchcfg
from test_switchcfg import INTENT, INTENT_RAW, _managed_inv


def _model(inv, dev=None):
    return switchcfg.build(inv, INTENT, dev or {}, model_name="CRS326")


def _whys(r):
    return {d["change"]: d["why"] for d in r["danger"]}


def test_safe_changes_are_not_dangerous():
    inv = _managed_inv()
    # an end-device port moved to another network, a port switched off: never red
    r = switchcfg.reconcile(inv, _model(inv, {"ports": {"ether2": {"mode": "access", "vlan": 20}, "ether4": {"mode": "off"}}}))
    assert r["changes"] and r["danger"] == [], r
    # nothing to do → nothing dangerous
    assert switchcfg.reconcile(inv, _model(inv))["danger"] == []


def test_uplink_and_management_are_dangerous():
    inv = _managed_inv()
    m = _model(inv)
    # somebody changed the native network of the uplink and the bridge in WinBox → returning it is dangerous
    bad = copy.deepcopy(inv)
    for b in bad["bridge_ports"]:
        if b["interface"] == "ether1":
            b["pvid"] = "20"
    for b in bad["bridges"]:
        if b["name"] == "bridge":
            b["pvid"] = "20"
    r = switchcfg.reconcile(bad, _model(bad))
    w = _whys(r)
    assert w["ether1: pvid 20 → 99"] == danger.UPLINK and w["management bridge: VLAN 20 → 99"] == danger.MGMT, r
    assert r["additive"] is False
    # the management address
    r = switchcfg.reconcile(inv, _model(inv, {"mgmt": {"mode": "static", "address": "192.168.99.50/24"}}))
    assert r["danger"] and all(d["why"] == danger.MGMT_ADDR for d in r["danger"]), r
    assert m["blockers"] == []


def test_port_with_a_switch_behind_it_and_clients():
    inv = _managed_inv()
    # ether3 leads to the AP cAP-chodba; the trunk to it limited to one network: the other networks are taken from a port with a switch behind it
    dev = {"ports": {"ether3": {"mode": "hybrid", "vlan": 99, "tagged": [10]}}}
    base = copy.deepcopy(inv)
    for v in base["bridge_vlans"]:
        if v["vlan-ids"] in ("10", "20"):
            v["tagged"] = ",".join(sorted(set(v["tagged"].split(",")) | {"ether3"}))
    r = switchcfg.reconcile(base, _model(base, dev))
    w = _whys(r)
    assert any(c.startswith("VLAN 20:") and why == danger.behind("cAP-chodba") for c, why in w.items()), r
    # LACP is always dangerous
    lacp = switchcfg.reconcile(inv, _model(inv, {"bonds": [{"name": "bond-mtc1", "ports": ["ether2", "ether4"], "mode": "access", "vlan": 10}]}))
    assert any(d["change"].startswith("LACP bond-mtc1") for d in lacp["danger"]), lacp
    # a network removed from an end-device port: red only with clients in it right now
    edge = copy.deepcopy(inv)
    for v in edge["bridge_vlans"]:
        if v["vlan-ids"] == "20":
            v["tagged"] = ",".join(sorted(set(v["tagged"].split(",")) | {"ether4"}))
    quiet = switchcfg.reconcile(edge, _model(edge))
    assert any(c.startswith("VLAN 20:") for c in quiet["changes"]) and quiet["danger"] == [], quiet
    busy = switchcfg.reconcile(edge, _model(edge), [{"port": "ether4", "vlan": 20}, {"port": "ether4", "vlan": 20}])
    assert [d["why"] for d in busy["danger"]] == [danger.clients(2)], busy


def test_gateway_sentences():
    red = danger.gateway(["síť Kancelar: adresa 192.168.10.1/24 → 192.168.11.1/24", "síť Kancelar: rozsah DHCP a → b",
                          "zrušit síť na vlan30", "DHCP server mtc-dhcp30 na vlan30: zrušit", "nová zóna hoste",
                          "správa routeru už ne z 10.0.0.0/24", "správa routeru povolena z 10.0.1.0/24",
                          "VPN server wg1: zrušit (i s klienty)", "VPN server wg1: port 13231 → 13232"])
    assert [d["change"].split(":")[0].split(" ")[0] for d in red] == ["síť", "zrušit", "DHCP", "správa", "VPN"], red
    assert danger.of_plan({"danger": [{"change": "x", "why": "y"}, "bad"]}) == [{"change": "x", "why": "y"}]
    assert danger.of_plan(None) == [] and danger.of_plan({"changes": []}) == []


def test_gateway_sentences_match_gwcfg_source():
    """The gateway part is recognised by its sentences – they must still be written that way in gwcfg."""
    import inspect

    from mtcontroller import gwcfg

    src = inspect.getsource(gwcfg)
    for piece in ('zrušit (i s klienty)', 'f"DHCP server {name} na {iface}: zrušit"', "adresa {old} → {n['address']}",
                  'f"zrušit síť na {iface}"', 'f"správa routeru už ne z {a}"'):
        assert piece in src, piece


def test_api_dangerous_plan_is_never_automatic():
    from helpers import drop_db, make_managed
    from test_flow import _login
    from test_switchcfg import _takeover_env

    from mtcontroller import autoapply, inventory, plans
    from mtcontroller.db import operator_scope
    from mtcontroller.services import ServiceError

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        inv = _managed_inv()
        for b in inv["bridge_ports"]:
            if b["interface"] == "ether1":
                b["pvid"] = "20"          # the uplink differs → its return is a dangerous step
        inventory.store(db, tid, sw, inv, [])
        make_managed(db, sw)
        # save = deploy: the plan is made but stays a draft, with the steps for the preview
        res = autoapply.site(db, settings, box, tid, sid, None, None, can_approve=True, wifi=False)
        it = res["devices"][0]
        assert it["result"] == "draft" and it["reason"] == danger.HELD and it["danger"][0]["why"] == danger.UPLINK, it
        assert "ether1: pvid 20 → 99" in it["changes"] and "command_id" not in it
        pid = it["plan_id"]
        # the automatic paths cannot approve it
        try:
            plans.approve_plan(db, settings, tid, pid, None)
            raise AssertionError("approved without confirmation")
        except ServiceError as e:
            assert str(e) == danger.HELD
        r = c.post(base + f"/plans/{pid}/approve")
        assert r.status_code == 400 and r.json()["detail"] == danger.HELD, r.text
        assert c.post(base + f"/plans/{pid}/approve", json_body={"danger_ok": "yes"}).status_code == 400
        # the list for Activity → Changes carries the dangerous steps
        row = next(x for x in c.get(base + "/plans?status=draft").json() if x["id"] == pid)
        assert row["changes"]["danger"][0]["change"] == "ether1: pvid 20 → 99" and "mng_port" in row
        # a person confirms
        r = c.post(base + f"/plans/{pid}/approve", json_body={"danger_ok": True})
        assert r.status_code == 200 and r.json()["command_id"], r.text
        with operator_scope(db) as tx:
            au = tx.fetchone("SELECT after FROM audit_log WHERE action = 'plan.approve' ORDER BY id DESC LIMIT 1")
            st = tx.fetchone("SELECT status::text AS s FROM config_plan WHERE id = %(i)s", {"i": pid})
        assert au["after"]["danger_confirmed"] == ["ether1: pvid 20 → 99"] and st["s"] == "queued"
    finally:
        drop_db(name)
