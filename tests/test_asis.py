"""Ports and bonds as they are (B5–B6 after the core switches were cut off on 2026-12-16):
a server trunk without LLDP must not become an access port, a bond made by hand is not touched, a bond is never
renamed (a removal + a new one drops the link)."""

import copy

from mtcontroller import intent, switchcfg
from test_switchcfg import INTENT, INTENT_RAW, _managed_inv


def _hyperv(inv):
    """ether2 = Hyper-V SET: VLANs 10 and 99 tagged, untagged frames dropped, no neighbour announces itself."""
    inv = copy.deepcopy(inv)
    for b in inv["bridge_ports"]:
        if b["interface"] == "ether2":
            b.update({"pvid": "1", "frame-types": switchcfg.FT_TRUNK_TAGGED})
    for v in inv["bridge_vlans"]:
        t, u = [x for x in v["tagged"].split(",") if x], [x for x in v["untagged"].split(",") if x]
        u = [x for x in u if x != "ether2"]
        if v["vlan-ids"] in ("10", "99"):
            t.append("ether2")
        v["tagged"], v["untagged"] = ",".join(t), ",".join(u)
    return inv


def test_server_trunk_kept_as_is():
    inv = _hyperv(_managed_inv())
    m = switchcfg.build(inv, INTENT, {}, model_name="CRS326")
    # without the exception the reconcile would make an access port out of it – the case that cut the VMs off
    r = switchcfg.reconcile(inv, m)
    assert any(c.startswith("ether2: pvid 1 → 10") for c in r["changes"]), r["changes"]
    found = switchcfg.ports_as_is(inv, INTENT, m)
    assert found == {"ether2": {"exception": {"mode": "hybrid", "native": False, "tagged": [10, 99]},
                                "now": "jen tagované 10, 99", "model": "access VLAN 10"}}
    # the exception keeps it exactly: no change on the port, the management VLAN stays tagged on it
    dev = intent.validate_device({"ports": {k: v["exception"] for k, v in found.items()}}, INTENT, None)
    assert dev["ports"]["ether2"] == {"mode": "hybrid", "tagged": [10, 99], "native": False}
    m2 = switchcfg.build(inv, INTENT, dev, model_name="CRS326")
    r2 = switchcfg.reconcile(inv, m2)
    assert r2["changes"] == [] and r2["apply"] == "", r2["changes"]
    v99 = next(v for v in m2["vlans"] if v["vid"] == 99)
    assert "ether2" in v99["tagged"] and "ether2" not in v99["untagged"]
    assert switchcfg.ports_as_is(inv, INTENT, m2) == {}
    # a new network does not reach the server port by itself (it is "as is"), the rest of the switch gets it
    more = intent.validate({"networks": INTENT["networks"] + [{"name": "Kamery", "vlan_id": 30, "purpose": "kamery"}]})
    r3 = switchcfg.reconcile(inv, switchcfg.build(inv, more, dev, model_name="CRS326"))
    assert r3["changes"] == ["nová VLAN 30 (Kamery)"] and r3["additive"] is True
    # validation: without a native VLAN at least one tagged
    try:
        intent.validate_device({"ports": {"ether2": {"mode": "hybrid", "native": False, "tagged": []}}}, INTENT, None)
        raise AssertionError("expected IntentError")
    except intent.IntentError:
        pass


def test_as_is_needs_vlan_filtering_and_skips_known_ports():
    # a factory bridge (no VLAN filtering): nothing worth keeping – the default applies
    assert switchcfg.ports_as_is(switchcfg_inv_factory(), INTENT, switchcfg.build(switchcfg_inv_factory(), INTENT, {})) == {}
    inv = _managed_inv()
    m = switchcfg.build(inv, INTENT, {}, model_name="CRS326")
    # a managed switch as the model made it: nothing to take over
    assert switchcfg.ports_as_is(inv, INTENT, m) == {}
    # a port moved by hand into another VLAN (access) → taken as access in that VLAN; a disabled port → off
    inv2 = copy.deepcopy(inv)
    for b in inv2["bridge_ports"]:
        if b["interface"] == "ether2":
            b["pvid"] = "20"
    for e in inv2["ethernet"]:
        if e["default-name"] == "ether4":
            e["disabled"] = "true"
    got = switchcfg.ports_as_is(inv2, INTENT, switchcfg.build(inv2, INTENT, {}, model_name="CRS326"))
    assert got["ether2"]["exception"] == {"mode": "access", "vlan": 20}
    assert got["ether4"] == {"exception": {"mode": "off"}, "now": "vypnutý", "model": "access VLAN 10"}
    # a port with an exception in the intent is never proposed
    dev = intent.validate_device({"ports": {"ether2": {"mode": "access", "vlan": 10}}}, INTENT, None)
    assert "ether2" not in switchcfg.ports_as_is(inv2, INTENT, switchcfg.build(inv2, INTENT, dev, model_name="CRS326"))


def switchcfg_inv_factory():
    from test_switchcfg import INV

    return copy.deepcopy(INV)


def test_hand_bond_untouched_and_no_rename():
    inv = _managed_inv()
    # a bond made by hand on ether3 + ether4 (bond2, no comment mtc) – its members are slaves, not bridge ports
    inv["bonds"] = [{"name": "bond2", "slaves": "ether3,ether4", "mode": "802.3ad", "comment": ""}]
    inv["interfaces"].append({"name": "bond2", "type": "bond"})
    inv["bridge_ports"] = [b for b in inv["bridge_ports"] if b["interface"] not in ("ether3", "ether4")] + [
        {"bridge": "bridge", "interface": "bond2"}]
    m = switchcfg.build(inv, INTENT, {}, model_name="CRS326")
    assert not any(p["port"] in ("ether3", "ether4") for p in m["ports"])
    assert any("LACP bond2 (ether3, ether4) je ruční" in w for w in m["warnings"])
    a = switchcfg.reconcile(inv, m)["apply"]
    assert 'interface="ether3"' not in a and 'interface="ether4"' not in a and "bonding" not in a
    # the same ports in the intent under another name → the device name stays, only marked with the comment mtc
    dev = {"bonds": [{"name": "bond-mtc1", "ports": ["ether3", "ether4"], "mode": "trunk"}]}
    m2 = switchcfg.build(inv, INTENT, dev, model_name="CRS326")
    assert [p["port"] for p in m2["ports"] if p.get("bond")] == ["bond2"]
    r = switchcfg.reconcile(inv, m2)
    assert '/interface bonding set [find name="bond2"] comment="mtc"' in r["apply"]
    assert "bonding add" not in r["apply"] and "bonding remove" not in r["apply"]
    assert '/interface bonding set [find name="bond2"] comment=""' in r["revert"]
    assert "LACP bond2: převzít do řízení (označit komentářem mtc)" in r["changes"]
    # an mtc bond with the same ports as the intent bond under another name (the 2026-12-16 case bond1 → bond-mtc1)
    inv["bonds"][0]["comment"] = "mtc"
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, dev, model_name="CRS326"))
    assert "bonding add" not in r["apply"] and "bonding remove" not in r["apply"] and "bonding set" not in r["apply"]


def test_api_as_is_and_takeover():
    from helpers import drop_db
    from test_flow import _login
    from test_switchcfg import _takeover_env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        # before the takeover the switch already has VLANs (filtering on) with a server port on ether2
        inv = _hyperv(_managed_inv())
        inventory.store(db, tid, sw, inv, [])
        pv = c.get(base + f"/devices/{sw}/takeover").json()
        assert [x["port"] for x in pv["as_is"]] == ["ether2"]
        assert c.get(base + f"/devices/{sw}/ports-as-is").json()["ports"][0]["now"] == "jen tagované 10, 99"
        # the takeover is a clean build from the intent: it takes nothing over by itself – the ports that differ need
        # an explicit confirmation (or taking them into the intent first)
        r = c.post(base + f"/devices/{sw}/takeover", json_body={})
        assert r.status_code == 400 and "ether2 dnes nesou něco jiného" in r.json()["detail"]
        r = c.post(base + f"/devices/{sw}/takeover", json_body={"confirm_ports": True})
        assert r.status_code == 201, r.text
        with operator_scope(db) as tx:
            di = tx.fetchone("SELECT ports FROM device_intent WHERE device_id = %(d)s", {"d": sw})
            assert not (di and (di["ports"] or {}).get("ether2"))
            tx.execute("UPDATE config_plan SET status = 'discarded' WHERE device_id = %(d)s", {"d": sw})
        # the operator takes the port into the device intent before the takeover – the clean build then keeps it
        r = c.post(base + f"/devices/{sw}/ports-as-is", json_body={"ports": ["ether2"]})
        assert r.status_code == 200 and r.json()["saved"] == ["ether2"], r.text
        with operator_scope(db) as tx:
            di = tx.fetchone("SELECT ports FROM device_intent WHERE device_id = %(d)s", {"d": sw})["ports"]
            au = tx.fetchone("SELECT after FROM audit_log WHERE action = 'device.intent_as_is'")["after"]
        assert di["ether2"] == {"mode": "hybrid", "tagged": [10, 99], "native": False} and au["why"] == "proposal"
        assert c.get(base + f"/devices/{sw}/ports-as-is").json()["ports"] == []
        pv = c.get(base + f"/devices/{sw}/takeover").json()
        assert pv["as_is"] == [] and c.post(base + f"/devices/{sw}/takeover", json_body={}).status_code == 201
        # a managed switch: the proposal is taken by hand, only the selected ports
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_intent SET ports = '{}'::jsonb WHERE device_id = %(d)s", {"d": sw})
            tx.execute("UPDATE device SET managed_at = now() WHERE id = %(d)s", {"d": sw})
        assert c.post(base + f"/devices/{sw}/ports-as-is", json_body={"ports": []}).status_code == 400
        assert c.post(base + f"/devices/{sw}/ports-as-is", json_body={"ports": ["ether5"]}).status_code == 400
        r = c.post(base + f"/devices/{sw}/ports-as-is", json_body={"ports": ["ether2"]})
        assert r.status_code == 200 and r.json()["saved"] == ["ether2"], r.text
        pv = c.get(base + f"/devices/{sw}/takeover").json()
        assert pv["as_is"] == [] and not any("ether2" in x for x in pv["reconcile"]["changes"])
    finally:
        drop_db(name)


def test_hand_bond_on_clean_takeover():
    """A clean configuration (takeover = reset) would drop a bond made by hand: a blocker until it is taken into the
    intent – as it is, including the VLANs it carries today."""
    inv = _managed_inv()
    inv["bonds"] = [{"name": "bond2", "slaves": "ether3,ether4", "mode": "802.3ad", "comment": "",
                     "lacp-rate": "1sec", "transmit-hash-policy": "layer-3-and-4"}]
    inv["interfaces"].append({"name": "bond2", "type": "bond"})
    inv["bridge_ports"] = [b for b in inv["bridge_ports"] if b["interface"] not in ("ether3", "ether4")] + [
        {"bridge": "bridge", "interface": "bond2", "pvid": "1", "frame-types": switchcfg.FT_TRUNK_TAGGED}]
    for v in inv["bridge_vlans"]:
        if v["vlan-ids"] in ("10", "99"):
            v["tagged"] = ",".join([x for x in v["tagged"].split(",") if x] + ["bond2"])
    m = switchcfg.build(inv, INTENT, {}, model_name="CRS326", clean=True)
    assert any(b.startswith("LACP bond2 (ether3, ether4) není v záměru") for b in m["blockers"])
    # managed (not clean): only a warning, the bond is left alone
    assert not switchcfg.build(inv, INTENT, {}, model_name="CRS326")["blockers"]
    found = switchcfg.bonds_as_is(inv, INTENT, m)
    assert found["bond2"]["bond"] == {"name": "bond2", "ports": ["ether3", "ether4"], "lacp_rate": "1sec",
                                      "hash": "layer-3-and-4", "mode": "hybrid", "native": False, "tagged": [10, 99]}
    assert found["bond2"]["now"] == "LACP ether3+ether4, jen tagované 10, 99"
    dev = intent.validate_device({"bonds": [found["bond2"]["bond"]]}, INTENT, None)
    assert dev["bonds"][0]["native"] is False
    m2 = switchcfg.build(inv, INTENT, dev, model_name="CRS326", clean=True)
    assert not m2["blockers"] and switchcfg.bonds_as_is(inv, INTENT, m2) == {}
    b = next(p for p in m2["ports"] if p["port"] == "bond2")
    assert b["frame_types"] == switchcfg.FT_TRUNK_TAGGED and b["tagged"] == [10, 99] and b["pvid"] == 1
    v99 = next(v for v in m2["vlans"] if v["vid"] == 99)
    assert "bond2" in v99["tagged"] and "bond2" not in v99["untagged"]
    # the managed reconcile of that state changes nothing on the bond (only marks it as the controller's)
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, dev, model_name="CRS326"))
    assert all("bond2" not in c or "převzít do řízení" in c for c in r["changes"]), r["changes"]
