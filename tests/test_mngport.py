"""Emergency access (C12–C14): a protected MNG port on managed switches, MAC WinBox only from the management network
and the printable settings sheet."""

import copy

from mtcontroller import intent, switchcfg
from test_switchcfg import INTENT, INTENT_RAW, _ascii, _managed_inv


def test_mng_port_in_the_model_and_the_reconcile():
    inv = _managed_inv()
    dev = intent.validate_device({"mng_port": "ether4"}, INTENT, None)
    m = switchcfg.build(inv, INTENT, dev, model_name="CRS326")
    assert m["blockers"] == [] and m["mng"] == "ether4"
    it = next(p for p in m["ports"] if p["port"] == "ether4")
    assert it["mode"] == "access" and it["pvid"] == 99 and it["mng"] is True and it["comment"] == "MNG"
    assert it["frame_types"] == switchcfg.FT_ACCESS and it["reason"] == switchcfg.MNG_REASON
    v99 = next(v for v in m["vlans"] if v["vid"] == 99)
    assert "ether4" in v99["untagged"]
    r = switchcfg.reconcile(inv, m)
    assert any(c.startswith("ether4: pvid 10 → 99") for c in r["changes"]), r["changes"]
    assert 'interface="ether4"] comment="mtc MNG"' in r["apply"] and r["additive"] is False
    _ascii(r["apply"] + r["revert"])
    # the clean configuration of a takeover carries the mark too
    assert 'interface="ether4" pvid=99' in switchcfg.config_body(m) and 'comment="mtc MNG"' in switchcfg.config_body(m)
    # once deployed there is nothing to do
    inv2 = copy.deepcopy(inv)
    for b in inv2["bridge_ports"]:
        if b["interface"] == "ether4":
            b.update({"pvid": "99", "comment": "mtc MNG"})
    for v in inv2["bridge_vlans"]:
        u = [x for x in v["untagged"].split(",") if x and x != "ether4"]
        v["untagged"] = ",".join(u + (["ether4"] if v["vlan-ids"] == "99" else []))
    assert switchcfg.reconcile(inv2, switchcfg.build(inv2, INTENT, dev, model_name="CRS326"))["changes"] == []
    # somebody moved the port in WinBox → the reconcile returns it
    for b in inv2["bridge_ports"]:
        if b["interface"] == "ether4":
            b["pvid"] = "20"
    back = switchcfg.reconcile(inv2, switchcfg.build(inv2, INTENT, dev, model_name="CRS326"))
    assert any(c.startswith("ether4: pvid 20 → 99") for c in back["changes"]), back["changes"]


def test_mng_port_cannot_be_uplink_bond_or_have_an_exception():
    inv = _managed_inv()
    up = switchcfg.build(inv, INTENT, {"mng_port": "ether1"}, model_name="CRS326")
    assert any("MNG port ether1 je uplink" in b for b in up["blockers"]) and up["mng"] is None
    gone = switchcfg.build(inv, INTENT, {"mng_port": "ether99"}, model_name="CRS326")
    assert any("MNG port ether99 na zařízení není" in b for b in gone["blockers"])
    # an AP has no MNG port: the choice is ignored, not a blocker
    for bad in ({"mng_port": "ether4", "ports": {"ether4": {"mode": "access", "vlan": 20}}},
                {"mng_port": "ether4", "bonds": [{"name": "bond1", "ports": ["ether4", "ether2"]}]},
                {"mng_port": "bad name"}):
        try:
            intent.validate_device(bad, INTENT, None)
            raise AssertionError(f"expected IntentError for {bad}")
        except intent.IntentError as e:
            assert "MNG" in str(e)
    assert intent.validate_device({}, INTENT, None)["mng_port"] is None


def test_mac_winbox_only_from_management():
    inv = _managed_inv()
    m = switchcfg.build(inv, INTENT, {}, model_name="CRS326")
    body = switchcfg.config_body(m)
    assert '/tool mac-server set allowed-interface-list=none' in body
    assert '/interface list member add list="mtc-mgmt" interface="bridge" comment="mtc"' in body
    assert '/tool mac-server mac-winbox set allowed-interface-list="mtc-mgmt"' in body
    _ascii(body)
    # the management VLAN interface above the bridge (a prepared switch): the list holds that interface
    assert 'interface="vlan99-mgmt" comment="mtc"' in "\n".join(switchcfg.mac_winbox_lines("vlan99-mgmt"))
    # reconcile: without the inventory sections nothing (they come once an hour), with "all" a change that needs approval
    assert switchcfg.reconcile(inv, m)["changes"] == []
    inv2 = dict(inv, mac_winbox={"allowed-interface-list": "all"}, mac_server={"allowed-interface-list": "all"})
    r = switchcfg.reconcile(inv2, m)
    assert r["changes"] == ["MAC WinBox jen ze sítě správy", "MAC-Telnet vypnout"] and r["additive"] is False
    assert '/tool mac-server mac-winbox set allowed-interface-list="all"' in r["revert"]
    assert '/tool mac-server set allowed-interface-list="all"' in r["revert"]
    _ascii(r["apply"] + r["revert"])
    done = dict(inv, mac_winbox={"allowed-interface-list": "mtc-mgmt"}, mac_server={"allowed-interface-list": "none"},
                if_list_members=[{"list": "mtc-mgmt", "interface": "bridge"}])
    assert switchcfg.reconcile(done, m)["changes"] == []
    # a foreign member of the list is removed again
    extra = dict(done, if_list_members=done["if_list_members"] + [{"list": "mtc-mgmt", "interface": "ether7"}])
    assert switchcfg.reconcile(extra, m)["changes"] == ["MAC WinBox jen ze sítě správy"]


def test_api_mng_port_protection_and_sheet():
    from helpers import drop_db, make_managed
    from test_flow import _login
    from test_switchcfg import _takeover_env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        inventory.store(db, tid, sw, _managed_inv(), [])
        make_managed(db, sw)
        v = c.get(base + f"/devices/{sw}/mng-port").json()
        assert v["mng_port"] is None and v["refused"] is None and v["network"]["vlan_id"] == 99
        st = {p["port"]: p for p in v["ports"]}
        assert st["ether1"]["state"] == "blocked" and st["ether1"]["why"] == "uplink"
        # the uplink and an unknown port are refused
        assert c.put(base + f"/devices/{sw}/mng-port", json_body={"port": "ether1"}).status_code == 400
        assert c.put(base + f"/devices/{sw}/mng-port", json_body={"port": "ether99"}).status_code == 400
        r = c.put(base + f"/devices/{sw}/mng-port", json_body={"port": "ether4"})
        assert r.status_code == 200 and r.json()["mng_port"] == "ether4" and r.json()["changed"] is True, r.text
        with operator_scope(db) as tx:
            au = tx.fetchone("SELECT before, after FROM audit_log WHERE action = 'device.mng_port'")
            plan = tx.fetchone("""SELECT summary, script FROM config_plan WHERE device_id = %(d)s AND module = 'switch'
                                  ORDER BY id DESC LIMIT 1""", {"d": sw})
        assert au["before"] == {"mng_port": None} and au["after"] == {"mng_port": "ether4"}
        assert plan and "ether4" in plan["summary"] and 'comment="mtc MNG"' in plan["script"]
        v = c.get(base + f"/devices/{sw}/mng-port").json()
        assert v["mng_port"] == "ether4" and {p["port"]: p for p in v["ports"]}["ether4"]["state"] == "mng"
        assert c.get(base + f"/devices/{sw}").json()["mng_port"] == "ether4"
        assert c.get(base + f"/devices/{sw}/ports/ether4").json()["mng"] is True
        # protected: the port editor, the exceptions form, a bulk change and LACP all refuse it
        r = c.post(base + f"/devices/{sw}/ports/ether4/plan", json_body={"desired": {"pvid": 20}, "apply": True})
        assert r.status_code == 400 and "MNG port" in r.json()["detail"], r.text
        r = c.post(base + f"/devices/{sw}/ports/ether4/plan", json_body={"desired": {"comment": "x"}})
        assert r.status_code == 400 and "MNG port" in r.json()["detail"], r.text
        r = c.put(base + f"/devices/{sw}/intent", json_body={"ports": {"ether4": {"mode": "access", "vlan": 20}}})
        assert r.status_code == 400 and "MNG port" in r.json()["detail"], r.text
        r = c.post(base + "/ports/bulk", json_body={"targets": [{"device_id": sw, "ports": ["ether4"]}],
                                                    "desired": {"pvid": 20}, "apply": True})
        assert r.status_code == 201 and "MNG port" in r.json()["results"][0]["error"], r.text
        # together with other ports it is skipped, the rest goes through
        r = c.post(base + "/ports/bulk", json_body={"targets": [{"device_id": sw, "ports": ["ether4", "ether2"]}],
                                                    "desired": {"pvid": 20}, "apply": True})
        res = r.json()["results"][0]
        assert res["skipped"] == ["ether4"] and "error" not in res, r.text
        with operator_scope(db) as tx:
            di = tx.fetchone("SELECT ports, mng_port FROM device_intent WHERE device_id = %(d)s", {"d": sw})
        assert di["mng_port"] == "ether4" and "ether4" not in di["ports"] and di["ports"]["ether2"]["vlan"] == 20
        # the exceptions form does not drop the MNG port
        assert c.put(base + f"/devices/{sw}/intent", json_body={"ports": {}}).status_code == 200, r.text
        assert c.get(base + f"/devices/{sw}/mng-port").json()["mng_port"] == "ether4"
        # the sheet: the state from the inventory, the MNG port marked, no secrets
        sh = c.get(base + f"/devices/{sw}/sheet").json()
        assert sh["mng_port"] == "ether4" and sh["device"]["managed"] is True and sh["mgmt"]["vlan_id"] == 99
        assert any(r["mng"] and r["ports"] == ["ether4"] for r in sh["ports"])
        assert any(r["uplink"] for r in sh["ports"]) and [n["vlan_id"] for n in sh["networks"]] == [10, 20, 99]
        assert "password" not in str(sh).lower() and "token" not in str(sh).lower()
        # removing it
        r = c.put(base + f"/devices/{sw}/mng-port", json_body={"port": None})
        assert r.status_code == 200 and r.json()["mng_port"] is None
        assert c.get(base + f"/devices/{sw}/ports/ether4").json()["mng"] is False
        # an AP has no MNG port
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_intent SET role = 'ap' WHERE device_id = %(d)s", {"d": sw})
        r = c.put(base + f"/devices/{sw}/mng-port", json_body={"port": "ether4"})
        assert r.status_code == 400 and "access point" in r.json()["detail"]
        assert "access point" in c.get(base + f"/devices/{sw}/mng-port").json()["refused"]
    finally:
        drop_db(name)
