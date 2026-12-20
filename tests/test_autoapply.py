"""Save = deploy: changes of the intent and ports of a managed switch go straight to the device (with revert)."""

import copy

from test_switchcfg import INTENT, INTENT_RAW, INV, _managed_inv

from mtcontroller import autoapply, intent, switchcfg


def test_override_for_profiles():
    st = {"pvid": 10, "tagged": [], "disabled": False}
    vids = [10, 20, 99]
    assert autoapply.override_for({"pvid": 10, "tagged": [], "disabled": False}, st, vids) is None
    assert autoapply.override_for({"pvid": 20, "tagged": []}, st, vids) == {"mode": "access", "vlan": 20}
    # all site networks tagged (built-in trunk) → trunk by the intent
    assert autoapply.override_for({"pvid": 10, "tagged": ["20", "99"]}, st, vids) == {"mode": "trunk"}
    assert autoapply.override_for({"pvid": 10, "tagged": ["20"]}, st, vids) == {"mode": "hybrid", "vlan": 10, "tagged": [20]}
    assert autoapply.override_for({"disabled": True}, st, vids) == {"mode": "off"}
    assert autoapply.split({"pvid": 1, "poe": "off", "comment": "x"}) == ({"pvid": 1}, {"poe": "off", "comment": "x"})


def test_hybrid_port_in_model():
    di = intent.validate_device({"ports": {"ether2": {"mode": "hybrid", "vlan": 10, "tagged": [20, 10]}}}, INTENT, None)
    assert di["ports"]["ether2"] == {"mode": "hybrid", "vlan": 10, "tagged": [10, 20]}
    m = switchcfg.build(INV, INTENT, di, model_name="CRS326")
    p2 = next(p for p in m["ports"] if p["port"] == "ether2")
    assert p2["pvid"] == 10 and p2["tagged"] == [20] and p2["frame_types"] == switchcfg.FT_ALL
    v = {x["vid"]: x for x in m["vlans"]}
    assert "ether2" in v[10]["untagged"] and "ether2" in v[20]["tagged"] and "ether2" not in v[99]["tagged"]
    r = switchcfg.reconcile(_managed_inv(), m)
    assert "pvid" not in r["apply"] or "frame-types=admit-all" in r["apply"]
    assert any(c.startswith("VLAN 20") for c in r["changes"])
    try:
        intent.validate_device({"ports": {"ether2": {"mode": "hybrid", "vlan": 10, "tagged": [30]}}}, INTENT, None)
        raise AssertionError("neznámá VLAN prošla")
    except intent.IntentError:
        pass


def _managed_env():
    from test_modules import _adopted, _env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid = _env()
    sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "SW-sklad")
    inventory.store(db, tid, sw, copy.deepcopy(_managed_inv()), [])
    with operator_scope(db) as tx:
        tx.execute("UPDATE device SET managed_at = now(), role = 'switch', model = 'CRS326' WHERE id = %(d)s", {"d": sw})
    return db, name, settings, box, app, tid, sid, sw, operator_scope


def test_save_applies_and_port_edit_goes_to_intent():
    from helpers import drop_db
    from test_flow import _login

    db, name, settings, box, app, tid, sid, sw, operator_scope = _managed_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        r = c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW)
        assert r.status_code == 200 and r.json()["apply"]["devices"][0]["result"] == "ok", r.text
        # new network → the reconcile is deployed at once (no manual approval)
        more = dict(INTENT_RAW, networks=INTENT_RAW["networks"] + [{"name": "Kamery", "vlan_id": 30, "purpose": "kamery"}])
        ap = c.put(base + f"/sites/{sid}/intent", json_body=more).json()["apply"]
        d0 = ap["devices"][0]
        assert d0["result"] == "applying" and d0["command_id"] and "VLAN 30" in d0["summary"], ap
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT status::text AS s FROM config_plan WHERE id = %(i)s", {"i": d0["plan_id"]})["s"] == "queued"
        stt = c.get(base + f"/plans/status?ids={d0['plan_id']},abc").json()
        assert stt == [{"id": d0["plan_id"], "status": "queued", "device": "SW-sklad", "guard": None, "guard_note": ""}], stt
        assert c.get(base + "/plans/status").json() == []
        # port of a managed switch: VLAN into the device intent, PoE/description via a port plan
        r = c.post(base + f"/devices/{sw}/ports/ether2/plan",
                   json_body={"desired": {"pvid": 20, "tagged": [], "disabled": False, "comment": "tiskarna"}, "apply": True})
        assert r.status_code == 201, r.text
        out = r.json()
        assert out["managed"] and out["apply"]["devices"][0]["result"] == "applying" and out["command_id"], out
        with operator_scope(db) as tx:
            di = tx.fetchone("SELECT ports FROM device_intent WHERE device_id = %(d)s", {"d": sw})["ports"]
            acts = [x["action"] for x in tx.fetchall("SELECT action FROM audit_log ORDER BY id")]
        assert di["ether2"] == {"mode": "access", "vlan": 20}
        assert "device.intent" in acts and acts.count("plan.approve") >= 3
        # the uplink must not be an access port – nothing is saved
        r = c.post(base + f"/devices/{sw}/ports/ether1/plan", json_body={"desired": {"pvid": 10, "tagged": []}, "apply": True})
        assert r.status_code == 400 and "uplink" in r.json()["detail"]
        # "Prepare site VLANs" is gone (a managed device gets the site VLANs with the reconcile)
        assert c.post(base + f"/devices/{sw}/bonds", json_body={"kind": "site_vlans"}).status_code == 400
        # LACP on a managed device: non-adjacent ports, the bond goes into the intent
        r = c.post(base + f"/devices/{sw}/bonds", json_body={"kind": "lacp", "ports": ["ether2", "sfp1"]})
        assert r.status_code == 201, r.text
        out = r.json()
        assert out["managed"] and out["summary"] == "LACP bond-mtc1", out
        d0 = out["apply"]["devices"][0]
        # LACP is a dangerous change: the plan is made, but it waits for a person (never deployed by itself)
        assert d0["result"] == "draft" and "LACP bond-mtc1: ether2 + sfp1" in d0["summary"], out
        assert d0["danger"][0]["change"] == "LACP bond-mtc1: ether2 + sfp1" and "command_id" not in d0, out
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT ports, bonds FROM device_intent WHERE device_id = %(d)s", {"d": sw})
            sc = tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": d0["plan_id"]})["script"]
        # the bond VLAN is taken from the first port (ether2 = access in VLAN 10 by the inventory)
        assert row["bonds"] == [{"name": "bond-mtc1", "ports": ["ether2", "sfp1"], "mode": "access", "vlan": 10,
                                 "lacp_rate": "30secs", "hash": "layer-2-and-3"}]
        assert "ether2" not in row["ports"], row  # a bond member has no exception of its own
        assert 'bonding add name="bond-mtc1" slaves="ether2,sfp1" mode=802.3ad' in sc
        # a port may not be in two bonds; an uplink with a mode other than trunk not
        r = c.post(base + f"/devices/{sw}/bonds", json_body={"kind": "lacp", "ports": ["ether2", "ether4"]})
        assert r.status_code == 400 and "jiném bondu" in r.json()["detail"], r.text
        r = c.post(base + f"/devices/{sw}/bonds", json_body={"kind": "lacp", "ports": ["ether4"]})
        assert r.status_code == 400 and "2 až 8" in r.json()["detail"]
        # bond removal
        r = c.post(base + f"/devices/{sw}/bonds", json_body={"kind": "bond_remove", "name": "bond-mtc1"})
        assert r.status_code == 201 and r.json()["summary"] == "LACP zrušeno", r.text
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT bonds FROM device_intent WHERE device_id = %(d)s", {"d": sw})["bonds"] == []
        r = c.post(base + f"/devices/{sw}/bonds", json_body={"kind": "bond_remove", "name": "bond-mtc1"})
        assert r.status_code == 400
        assert c.get(base + f"/devices/{sw}").json()["site_vlans"] is None
        # four eyes: module in the list → the plan stays for approval by another admin
        settings.security.four_eyes_modules = ["switch"]
        cams = dict(INTENT_RAW, networks=INTENT_RAW["networks"] + [{"name": "Sklad", "vlan_id": 40, "purpose": "lan"}])
        ap = c.put(base + f"/sites/{sid}/intent", json_body=cams).json()["apply"]
        assert ap["devices"][0]["result"] == "draft" and "jiný uživatel" in ap["devices"][0]["reason"], ap
    finally:
        drop_db(name)


def test_drift_holds_the_plan():
    """A device that already differs from the intent (a manual edit on the switch) does not get the plan approved
    automatically when a network is added – the plan would also revert the manual edit, which can cut off traffic
    the safeguard does not see (it only checks that the controller reaches the device)."""
    from helpers import drop_db
    from test_flow import _login

    from mtcontroller import inventory

    db, name, settings, box, app, tid, sid, sw, operator_scope = _managed_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).json()["apply"]["devices"][0]["result"] == "ok"
        # someone moved ether3 to another VLAN directly on the switch (the next inventory shows it)
        with operator_scope(db) as tx:
            inv = inventory.load(tx, sw)
        orig = next(bp.get("pvid") for bp in inv["bridge_ports"] if bp.get("interface") == "ether3")
        for bp in inv["bridge_ports"]:
            if bp.get("interface") == "ether3":
                bp["pvid"] = "20"
        inventory.store(db, tid, sw, inv, [])
        before = autoapply.drift(db, settings, tid, sid)
        assert any("ether3" in x for x in before[sw]), before
        more = dict(INTENT_RAW, networks=INTENT_RAW["networks"] + [{"name": "Kamery", "vlan_id": 30, "purpose": "kamery"}])
        d0 = c.put(base + f"/sites/{sid}/intent", json_body=more).json()["apply"]["devices"][0]
        assert d0["result"] == "draft" and "lišilo od záměru" in d0["reason"] and "ether3" in d0["reason"], d0
        assert any("ether3" in x for x in d0["drift"]) and "command_id" not in d0
        with operator_scope(db) as tx:
            st = tx.fetchone("SELECT status::text AS s, script FROM config_plan WHERE id = %(i)s", {"i": d0["plan_id"]})
        assert st["s"] == "draft" and "vlan-ids=30" in st["script"]
        # the held plan is not deployed: the intent with VLAN 30 still differs → the next save is held too
        assert any("VLAN 30" in x for x in autoapply.drift(db, settings, tid, sid)[sw])
        # in sync again (the manual edit reverted on the device, the network dropped) → saving deploys at once again
        for bp in inv["bridge_ports"]:
            if bp.get("interface") == "ether3":
                bp["pvid"] = orig
        inventory.store(db, tid, sw, inv, [])
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).json()["apply"]["devices"][0]["result"] == "ok"
        assert autoapply.drift(db, settings, tid, sid)[sw] == []
        cams = dict(INTENT_RAW, networks=INTENT_RAW["networks"] + [{"name": "Sklad", "vlan_id": 40, "purpose": "lan"}])
        d1 = c.put(base + f"/sites/{sid}/intent", json_body=cams).json()["apply"]["devices"][0]
        assert d1["result"] == "applying", d1
        # our own plan in flight is not a difference made outside the controller
        assert sw not in autoapply.drift(db, settings, tid, sid)
    finally:
        drop_db(name)
