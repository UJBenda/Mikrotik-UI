"""Managed mode F5a: site intent, switch model, takeover bootstrap and reconcile."""

import copy
import re

from mtcontroller import intent, switchcfg

INTENT = intent.validate({
    "networks": [
        {"name": "Management", "vlan_id": 99, "purpose": "mgmt", "subnet": "192.168.77.0/24", "gateway": "192.168.77.1"},
        {"name": "Kancelář", "vlan_id": 10, "purpose": "lan"},
        {"name": "Hosté", "vlan_id": 20, "purpose": "hoste"},
    ],
})

GW_MAC = "AA:BB:CC:00:00:01"

INV = {
    "identity": {"name": "SW-sklad"},
    "interfaces": [{"name": n, "type": "ether"} for n in ("ether1", "ether2", "ether3", "ether4", "ether5-tiskarna", "sfp1")]
    + [{"name": "bridge", "type": "bridge"}],
    "ethernet": [{"name": n, "default-name": d, "loop-protect": "default"} for n, d in
                 (("ether1", "ether1"), ("ether2", "ether2"), ("ether3", "ether3"), ("ether4", "ether4"),
                  ("ether5-tiskarna", "ether5"), ("sfp1", "sfp1"))],
    "bridges": [{"name": "bridge", "vlan-filtering": "false", "protocol-mode": "rstp"}],
    "bridge_ports": [{"bridge": "bridge", "interface": n} for n in ("ether1", "ether2", "ether3", "ether4", "ether5-tiskarna", "sfp1")],
    "addresses": [{"address": "192.168.77.50/24", "interface": "bridge", "dynamic": "true"}],
    "dhcp_client": [{"interface": "bridge", "status": "bound", "address": "192.168.77.50/24", "gateway": "192.168.77.1"}],
    "routes_default": [{"dst-address": "0.0.0.0/0", "gateway": "192.168.77.1", "immediate-gw": "192.168.77.1%bridge",
                        "active": "true"}],
    "arp": [{"address": "192.168.77.1", "mac-address": GW_MAC, "interface": "bridge"}],
    "bridge_hosts": [{"mac-address": GW_MAC, "on-interface": "ether1", "bridge": "bridge"},
                     {"mac-address": "AA:BB:CC:00:00:99", "on-interface": "bridge", "local": "true"}],
    "neighbors": [
        {"interface": "ether3,bridge", "identity": "cAP-chodba", "platform": "MikroTik", "board": "cAPGi-5HaxD2HaxD"},
        {"interface": "ether4", "identity": "SIP-T46U", "platform": "Yealink", "system-caps-enabled": "bridge,telephone"},
    ],
    "fw_filter": [], "fw_nat": [],
}


def test_intent_validate():
    assert INTENT["mgmt_vlan"] == 99 and INTENT["access_vlan"] == 10 and INTENT["mgmt_native"] is True
    for bad, msg in [
        ({"networks": []}, "aspoň jednu"),
        ({"networks": [{"name": "a", "vlan_id": 5, "purpose": "lan"}]}, "management"),
        ({"networks": [{"name": "a", "vlan_id": 5, "purpose": "mgmt"}, {"name": "b", "vlan_id": 5}]}, "VLAN 5"),
        ({"networks": [{"name": "a", "vlan_id": 5000, "purpose": "mgmt"}]}, "1–4094"),
        ({"networks": [{"name": "a", "vlan_id": 5, "purpose": "mgmt", "subnet": "10.0.0.0/24", "gateway": "10.1.0.1"}]}, "není v podsíti"),
        ({"networks": [{"name": "a", "vlan_id": 5, "purpose": "mgmt"}], "access_vlan": 7}, "výchozí síť"),
    ]:
        try:
            intent.validate(bad)
            raise AssertionError(f"prošlo: {bad}")
        except intent.IntentError as e:
            assert msg in str(e), (msg, str(e))


def test_device_intent():
    d = intent.validate_device({"ports": {"ether2": {"mode": "access", "vlan": 20}, "sfp1": {"mode": "off"}},
                                "mgmt": {"mode": "static", "address": "192.168.77.11/24"}}, INTENT, {"ether2", "sfp1"})
    assert d["ports"]["ether2"] == {"mode": "access", "vlan": 20} and d["mgmt"]["address"] == "192.168.77.11/24"
    for bad in ({"ports": {"ether2": {"mode": "access", "vlan": 30}}}, {"ports": {"x;y": {"mode": "off"}}},
                {"mgmt": {"mode": "static", "address": "10.0.0.5/24"}}, {"ports": {"ether9": {"mode": "off"}}}):
        try:
            intent.validate_device(bad, INTENT, {"ether2", "sfp1"})
            raise AssertionError(f"prošlo: {bad}")
        except intent.IntentError:
            pass


def test_mgmt_path_bridge():
    p = switchcfg.mgmt_path(INV)
    assert p["uplink"] == "ether1" and p["mode"] == "dhcp" and p["tagged_vid"] is None
    assert p["gateway"] == "192.168.77.1" and "MAC brány" in p["how"]


def test_mgmt_path_port_and_vlan():
    # hEX defconf: DHCP client directly on ether1
    inv = {"ethernet": [{"name": "ether1", "default-name": "ether1"}, {"name": "ether2", "default-name": "ether2"}],
           "dhcp_client": [{"interface": "ether1", "status": "bound", "address": "10.0.0.5/24", "gateway": "10.0.0.1"}],
           "routes_default": [{"gateway": "10.0.0.1", "immediate-gw": "10.0.0.1%ether1", "active": "true"}]}
    p = switchcfg.mgmt_path(inv)
    assert p["uplink"] == "ether1" and p["how"] == "L3 přímo na portu"
    # tagged mgmt: VLAN interface on the bridge, static address, uplink from the root port
    inv = {"ethernet": [{"name": "sfp1", "default-name": "sfp1"}], "bridges": [{"name": "br"}],
           "vlans": [{"name": "mgmt", "vlan-id": "99", "interface": "br"}],
           "addresses": [{"address": "10.9.9.5/24", "interface": "mgmt"}],
           "routes_default": [{"gateway": "10.9.9.1", "immediate-gw": "10.9.9.1%mgmt", "active": "true"}],
           "dns": {"servers": "10.9.9.1"},
           "stp_ports": [{"interface": "sfp1", "role": "root-port"}]}
    p = switchcfg.mgmt_path(inv)
    assert p == {"l3": "mgmt", "address": "10.9.9.5/24", "gateway": "10.9.9.1", "mode": "static", "uplink": "sfp1",
                 "tagged_vid": 99, "how": "root port RSTP", "dns": ["10.9.9.1"]}


def test_build_model():
    m = switchcfg.build(INV, INTENT, {"ports": {"ether5-tiskarna": {"mode": "access", "vlan": 20}, "sfp1": {"mode": "off"}}},
                        model_name="CRS326-24G-2S+", identity="SW-sklad")
    assert m["blockers"] == []
    ports = {p["port"]: p for p in m["ports"]}
    assert ports["ether1"]["mode"] == "trunk" and ports["ether1"]["trusted"] and ports["ether1"]["pvid"] == 99
    assert ports["ether3"]["mode"] == "trunk" and "cAP-chodba" in ports["ether3"]["reason"]
    assert ports["ether4"]["mode"] == "access" and ports["ether4"]["pvid"] == 10    # a phone is not a trunk
    assert ports["ether5"]["pvid"] == 20 and ports["ether5"]["comment"] == "ether5-tiskarna"
    assert ports["sfp1"]["mode"] == "off"
    vl = {v["vid"]: v for v in m["vlans"]}
    assert vl[99] == {"vid": 99, "name": "Management", "tagged": [], "untagged": ["bridge", "ether1", "ether3"]}
    assert vl[10]["tagged"] == ["ether1", "ether3"] and vl[10]["untagged"] == ["ether2", "ether4"]
    assert vl[20]["untagged"] == ["ether5"]
    assert m["mgmt"] == {"vid": 99, "native": True, "mode": "dhcp"} and m["snooping"] is True


def test_build_blockers():
    tagged = dict(INTENT, mgmt_native=False)
    m = switchcfg.build(INV, tagged, {})
    assert any("tagovaný ve VLAN 99" in b for b in m["blockers"])
    m = switchcfg.build(INV, INTENT, {"ports": {"ether1": {"mode": "access"}}})
    assert any("uplink" in b for b in m["blockers"])
    inv = copy.deepcopy(INV)
    inv["bridge_hosts"] = []
    m = switchcfg.build(inv, INTENT, {})
    assert any("uplink" in b for b in m["blockers"])
    # tagged mgmt on trunks: trunk only tagged frames, mgmt tagged
    inv = copy.deepcopy(INV)
    inv["vlans"] = [{"name": "vlan99", "vlan-id": "99", "interface": "bridge"}]
    inv["dhcp_client"][0]["interface"] = "vlan99"
    inv["routes_default"][0]["immediate-gw"] = "192.168.77.1%vlan99"
    m = switchcfg.build(inv, tagged, {}, model_name="RB5009")
    assert m["blockers"] == [] and m["snooping"] is False
    up = next(p for p in m["ports"] if p["port"] == "ether1")
    assert up["frame_types"] == switchcfg.FT_TRUNK_TAGGED
    assert next(v for v in m["vlans"] if v["vid"] == 99)["tagged"] == ["ether1", "ether3"]


def test_static_mgmt_kept():
    inv = copy.deepcopy(INV)
    inv["dhcp_client"] = []
    inv["addresses"] = [{"address": "192.168.77.50/24", "interface": "bridge"}]
    inv["dns"] = {"servers": "192.168.77.1"}
    m = switchcfg.build(inv, INTENT, {})
    assert m["mgmt"]["mode"] == "static" and m["mgmt"]["address"] == "192.168.77.50/24"
    assert m["mgmt"]["gateway"] == "192.168.77.1" and m["mgmt"]["dns"] == ["192.168.77.1"]


def test_classify():
    assert switchcfg.classify(INV)["class"] == "simple"
    defconf = dict(INV, addresses=[{"address": "192.168.88.1/24", "interface": "bridge"}],
                   fw_filter=[{"chain": "input", "comment": "defconf: accept established"}],
                   fw_nat=[{"chain": "srcnat", "comment": "defconf: masquerade"}],
                   dhcp_servers=[{"name": "defconf", "interface": "bridge"}])
    c = switchcfg.classify(defconf)
    assert c["class"] == "factory" and any("DHCP server defconf" in r for r in c["removed"])
    router = dict(INV, fw_nat=[{"chain": "srcnat", "action": "masquerade"}],
                  interfaces=INV["interfaces"] + [{"name": "pppoe-out1", "type": "pppoe-out"}])
    c = switchcfg.classify(router)
    assert c["class"] == "custom" and "vlastní NAT" in c["custom"] and any("pppoe" in r for r in c["removed"])


def _ascii(script):
    bad = [ln for ln in script.splitlines() if not re.fullmatch(r"[\x20-\x7e\t]*", ln)]
    assert not bad, bad[:3]


def test_bootstrap_script():
    m = switchcfg.build(INV, INTENT, {"ports": {"sfp1": {"mode": "off"}}}, model_name="CRS326", identity="Sklad – přízemí")
    s = switchcfg.bootstrap(m, "/interface sstp-client add name=\"mtc-sstp\"", "/system script add name=\"mtc-checkin\"",
                            reverted_url="https://c.example/api/checkin/ack?id=7&status=reverted",
                            auth_header="Authorization: Bearer KEY", check_certificate="yes-without-crl",
                            backup_password="PW")
    _ascii(s)
    assert s.startswith("# MikroTik controller") and s.count("{") == s.count("}")
    # the revert is set before the configuration; vlan-filtering only after the VLAN table
    assert s.index("mtc-revert") < s.index("/interface bridge add")
    assert s.index("vlan-ids=99") < s.index("vlan-filtering=yes")
    assert 'comment="mtc-takeover"' in s and "backup load" in s and "Sklad - prizemi" in s
    assert "pvid=99" in s and 'untagged="bridge,ether1,ether3"' in s and "disabled=yes" in s
    assert "dhcp-client add interface=bridge" in s and 'mtc ether5-tiskarna' in s
    assert ':if (!$ok) do={ /system script run [find name="mtc-revert"] }' in s
    # the revert from the backup and its timer are the very first commands, outside the main block – before waiting for
    # ports; a stuck, faulty or truncated rest of the script no longer stops the revert
    cmds = [ln for ln in s.splitlines() if ln and not ln.startswith("#")]
    assert cmds[0].startswith('/system script add name="mtc-revert"') and cmds[1].startswith('/system script add name="mtc-confirm-tick"')
    assert cmds[2] == ":global mtcConfirmTicks 0" and cmds[3].startswith('/system scheduler add name="mtc-confirm"') and cmds[4] == "{"
    assert s.index('scheduler add name="mtc-confirm"') < s.index("[/interface ethernet find]") < s.index("/interface bridge add")
    head = s[:s.index("\n{\n")]
    assert head.count("{") == head.count("}") and ":local" not in "\n".join(c for c in cmds[:4] if c.startswith(":"))
    t = switchcfg.takeover_body("https://c.example/api/checkin/bootstrap?id=7", "Authorization: Bearer KEY",
                                "yes-without-crl", "PW")
    _ascii(t)
    # disk space: a check before the backup and a reserve after writing both files (full disk = truncated file)
    assert t.index("free-hdd-space] < 524288") < t.index("/system backup save") < t.index("/tool fetch") \
        < t.index("free-hdd-space] < 65536") < t.index("nasleduje reset konfigurace")
    assert t.count("{") == t.count("}") and "prevzeti zruseno" in t
    assert switchcfg.space_blocker({"resource": {"free-hdd-space": "3145728"}}) is None
    assert switchcfg.space_blocker({"resource": [{"free-hdd-space": 700000}]}).startswith("na zařízení je jen 0.7 MiB")
    assert switchcfg.space_blocker({}) is None and switchcfg.space_blocker({"resource": {"free-hdd-space": "?"}}) is None
    _ascii(switchcfg.TAKEOVER_TAIL + switchcfg.TAKEOVER_CONFIRM)


def _managed_inv():
    """Device inventory after takeover (by the model without exceptions)."""
    m = switchcfg.build(INV, INTENT, {}, model_name="CRS326")
    inv = copy.deepcopy(INV)
    inv["bridges"] = [{"name": "bridge", "vlan-filtering": "true", "pvid": "99"}]
    inv["bridge_ports"] = [{"bridge": "bridge", "interface": next(e["name"] for e in INV["ethernet"] if e["default-name"] == p["port"]),
                            "pvid": str(p["pvid"]), "frame-types": p["frame_types"], "trusted": "true" if p["trusted"] else "false"}
                           for p in m["ports"]]
    names = {"ether5": "ether5-tiskarna"}
    inv["bridge_vlans"] = [{"bridge": "bridge", "vlan-ids": str(v["vid"]), "tagged": ",".join(names.get(x, x) for x in v["tagged"]),
                            "untagged": ",".join(names.get(x, x) for x in v["untagged"]), "comment": f"mtc:v{v['vid']}"}
                           for v in m["vlans"]]
    for e in inv["ethernet"]:
        e["loop-protect"] = "off" if e["default-name"] in ("ether1", "ether3") else "on"
    return inv


def test_reconcile_nothing_and_new_vlan():
    inv = _managed_inv()
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, model_name="CRS326"))
    assert r["changes"] == [] and r["apply"] == "" and r["additive"] is False
    more = intent.validate({"networks": INTENT["networks"] + [{"name": "Kamery", "vlan_id": 30, "purpose": "kamery"}]})
    r = switchcfg.reconcile(inv, switchcfg.build(inv, more, {}, model_name="CRS326"))
    assert r["changes"] == ["nová VLAN 30 (Kamery)"] and r["additive"] is True
    assert 'vlan-ids=30 tagged="ether1,ether3" untagged=""' in r["apply"]
    assert r["revert"].strip() == "/interface bridge vlan remove [find bridge=bridge vlan-ids=30 dynamic=no]"
    _ascii(r["apply"] + r["revert"])


def test_reconcile_new_neighbor_and_port_change():
    inv = _managed_inv()
    # a managed switch appeared on ether2 → trunk
    inv["neighbors"].append({"interface": "ether2", "identity": "SW-2", "platform": "MikroTik"})
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, model_name="CRS326"))
    assert any(c.startswith("ether2: pvid 10 → 99") for c in r["changes"]) and r["additive"] is False
    assert "/interface bridge port set [find bridge=bridge interface=\"ether2\"] pvid=99 frame-types=admit-all" in r["apply"]
    assert "pvid=10 frame-types=admit-only-untagged-and-priority-tagged" in r["revert"]
    # printer port into the guest network (renamed port)
    inv = _managed_inv()
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {"ports": {"ether5-tiskarna": {"mode": "access", "vlan": 20}}},
                                                 model_name="CRS326"))
    assert '[find bridge=bridge interface="ether5-tiskarna"] pvid=20' in r["apply"]
    assert any(c.startswith("VLAN 10") for c in r["changes"]) and any(c.startswith("VLAN 20") for c in r["changes"])


def _bonded_inv(inv, model):
    """Inventory after deploying a model with bonds (as the next inventory will see it)."""
    out = copy.deepcopy(inv)
    names = {e["default-name"]: e["name"] for e in inv["ethernet"]}
    bonds = [p for p in model["ports"] if p.get("bond")]
    slaves = {names[s] for b in bonds for s in b["bond"]["slaves"]}
    out["bonds"] = [{"name": b["port"], "slaves": ",".join(names[s] for s in b["bond"]["slaves"]), "mode": "802.3ad",
                     "lacp-rate": b["bond"]["lacp_rate"], "transmit-hash-policy": b["bond"]["hash"], "comment": "mtc"}
                    for b in bonds]
    out["interfaces"] = out["interfaces"] + [{"name": b["port"], "type": "bond"} for b in bonds]
    out["bridge_ports"] = [b for b in out["bridge_ports"] if b["interface"] not in slaves] + [
        {"bridge": "bridge", "interface": b["port"], "pvid": str(b["pvid"]), "frame-types": b["frame_types"],
         "trusted": "true" if b["trusted"] else "false"} for b in bonds]
    out["bridge_vlans"] = [{"bridge": "bridge", "vlan-ids": str(v["vid"]), "tagged": ",".join(names.get(x, x) for x in v["tagged"]),
                            "untagged": ",".join(names.get(x, x) for x in v["untagged"]), "comment": f"mtc:v{v['vid']}"}
                           for v in model["vlans"]]
    return out


def test_lacp_managed_nonadjacent():
    inv = _managed_inv()
    di = intent.validate_device({"bonds": [{"name": "bond-mtc1", "ports": ["ether2", "sfp1"]}],
                                 "ports": {"ether2": {"mode": "access", "vlan": 20}}}, INTENT,
                                {"ether1", "ether2", "ether3", "ether4", "ether5-tiskarna", "sfp1"})
    assert di["ports"] == {} and di["bonds"][0]["mode"] == "trunk"
    for bad, msg in [([{"name": "b1", "ports": ["ether2"]}], "2 až 8"),
                     ([{"name": "b1", "ports": ["ether2", "ether9"]}], "na zařízení není"),
                     ([{"name": "b1", "ports": ["ether2", "ether4"]}, {"name": "b2", "ports": ["ether4", "sfp1"]}], "jiném bondu"),
                     ([{"name": "b 1", "ports": ["ether2", "ether4"]}], "jméno"),
                     ([{"name": "b1", "ports": ["ether2", "ether4"], "mode": "access", "vlan": 77}], "není v sítích")]:
        try:
            intent.validate_device({"bonds": bad}, INTENT, {"ether1", "ether2", "ether3", "ether4", "sfp1"})
            raise AssertionError(f"prošlo: {bad}")
        except intent.IntentError as e:
            assert msg in str(e), (msg, str(e))
    m = switchcfg.build(inv, INTENT, di, model_name="CRS326")
    assert m["blockers"] == []
    by = {p["port"]: p for p in m["ports"]}
    assert "ether2" not in by and "sfp1" not in by
    assert by["bond-mtc1"]["bond"]["slaves"] == ["ether2", "sfp1"] and by["bond-mtc1"]["mode"] == "trunk"
    v10 = next(v for v in m["vlans"] if v["vid"] == 10)
    assert "bond-mtc1" in v10["tagged"] and "ether2" not in v10["untagged"]
    r = switchcfg.reconcile(inv, m)
    a = r["apply"].splitlines()
    i_rm, i_bond = a.index('/interface bridge port remove [find bridge=bridge interface="ether2"]'), next(
        i for i, ln in enumerate(a) if ln.startswith('/interface bonding add name="bond-mtc1" slaves="ether2,sfp1" mode=802.3ad'))
    i_vlan = next(i for i, ln in enumerate(a) if "bridge vlan set" in ln and "bond-mtc1" in ln)
    i_port = next(i for i, ln in enumerate(a) if ln.startswith('/interface bridge port add bridge=bridge interface="bond-mtc1"'))
    assert i_rm < i_bond < i_vlan < i_port, a
    assert "LACP bond-mtc1: ether2 + sfp1" in r["changes"] and r["additive"] is False
    # revert: bond port gone, VLAN back, bond gone, members back into the bridge
    rv = r["revert"].splitlines()
    j_bp = rv.index('/interface bridge port remove [find bridge=bridge interface="bond-mtc1"]')
    j_vlan = max(i for i, ln in enumerate(rv) if "bridge vlan set" in ln)
    j_bond = rv.index('/interface bonding remove [find name="bond-mtc1" comment="mtc"]')
    j_mem = next(i for i, ln in enumerate(rv) if ln.startswith('/interface bridge port add bridge=bridge interface="ether2" pvid=10'))
    assert j_bp < j_vlan < j_bond < j_mem, rv
    assert not any("bond-mtc1" in ln for ln in rv[j_bond + 1:])
    _ascii(r["apply"] + r["revert"])
    # after deployment it is reconciled; the uplink is recognized through the bond too
    after = _bonded_inv(inv, m)
    assert switchcfg.reconcile(after, switchcfg.build(after, INTENT, di, model_name="CRS326"))["changes"] == []
    # another member (ether4 instead of sfp1): the new one out of the bridge, the old one back
    di2 = {"bonds": [{"name": "bond-mtc1", "ports": ["ether2", "ether4"], "mode": "trunk"}]}
    r = switchcfg.reconcile(after, switchcfg.build(after, INTENT, di2, model_name="CRS326"))
    assert '/interface bonding set [find name="bond-mtc1"] slaves="ether2,ether4"' in r["apply"]
    assert r["apply"].index('port remove [find bridge=bridge interface="ether4"]') < r["apply"].index("bonding set")
    assert '/interface bridge port add bridge=bridge interface="sfp1"' in r["apply"]
    assert 'slaves="ether2,sfp1"' in r["revert"]
    # removal: bond gone before the VLAN table, members back; the revert restores the bond before VLANs
    r = switchcfg.reconcile(after, switchcfg.build(after, INTENT, {}, model_name="CRS326"))
    a = r["apply"].splitlines()
    k_rm = a.index('/interface bonding remove [find name="bond-mtc1" comment="mtc"]')
    assert a.index('/interface bridge port remove [find bridge=bridge interface="bond-mtc1"]') < k_rm
    assert k_rm < next(i for i, ln in enumerate(a) if "bridge vlan set" in ln)
    assert any(ln.startswith('/interface bridge port add bridge=bridge interface="sfp1"') for ln in a)
    rv = r["revert"].splitlines()
    k_add = next(i for i, ln in enumerate(rv) if ln.startswith('/interface bonding add name="bond-mtc1" slaves="ether2,sfp1"'))
    assert rv.index('/interface bridge port remove [find bridge=bridge interface="sfp1"]') < k_add
    assert k_add < min(i for i, ln in enumerate(rv) if "bridge vlan set" in ln)
    assert k_add < next(i for i, ln in enumerate(rv) if ln.startswith('/interface bridge port add bridge=bridge interface="bond-mtc1"'))
    assert "zrušit LACP bond-mtc1 (ether2, sfp1)" in r["changes"]
    # LACP on the uplink: trunk, warning; access mode is a blocker
    up = switchcfg.build(inv, INTENT, {"bonds": [{"name": "bond-mtc1", "ports": ["ether1", "ether4"]}]}, model_name="CRS326")
    b = next(p for p in up["ports"] if p["port"] == "bond-mtc1")
    assert b["trusted"] and b["mode"] == "trunk" and any("uplinku" in w for w in up["warnings"]) and not up["blockers"]
    after_up = _bonded_inv(inv, up)
    after_up["bridge_hosts"][0]["on-interface"] = "bond-mtc1"
    assert switchcfg.mgmt_path(after_up)["uplink"] == "ether1"
    bad = switchcfg.build(inv, INTENT, {"bonds": [{"name": "bond-mtc1", "ports": ["ether1", "ether4"], "mode": "access"}]},
                          model_name="CRS326")
    assert any("uplink" in x for x in bad["blockers"])
    # a clean takeover creates the bond before its port in the bridge
    body = switchcfg.config_body(m)
    assert body.index("bonding add name=\"bond-mtc1\"") < body.index('port add bridge=bridge interface="bond-mtc1"')
    assert 'interface="ether2"' not in body.split("bridge vlan add")[0].replace('slaves="ether2,sfp1"', "")
    # access bond (a server in the guest VLAN)
    acc = switchcfg.build(inv, INTENT, {"bonds": [{"name": "bond-mtc1", "ports": ["ether2", "sfp1"], "mode": "access",
                                                    "vlan": 20}]}, model_name="CRS326")
    assert "bond-mtc1" in next(v for v in acc["vlans"] if v["vid"] == 20)["untagged"]
    assert "edge=yes" in next(ln for ln in switchcfg.reconcile(inv, acc)["apply"].splitlines() if 'interface="bond-mtc1"' in ln
                              and "port add" in ln)


def test_basis_changes():
    inv = _managed_inv()
    b = switchcfg.basis(inv)
    inv["bridge_ports"][1]["pvid"] = "20"
    assert switchcfg.basis(inv) != b


def test_from_observed():
    d = intent.from_observed([{"name": "bridge", "vlan_id": 1, "tagged": False, "subnet": "192.168.77.0/24", "gateway": "192.168.77.1"},
                              {"name": "vlan20", "comment": "hoste", "vlan_id": 20, "tagged": True, "subnet": "10.20.0.0/24"}])
    v = intent.validate(d)
    assert v["mgmt_vlan"] == 1 and v["access_vlan"] == 20


# --- the whole flow via the API and check-in (DB) ---------------------------------------------------------------

def _takeover_env():
    from test_modules import _adopted, _env

    from mtcontroller import inventory

    db, name, settings, box, app, tid, sid = _env()
    sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "SW-sklad")
    inventory.store(db, tid, sw, copy.deepcopy(INV), [])
    return db, name, settings, box, app, tid, sid, sw


def _plan(db, pid):
    from mtcontroller.db import operator_scope

    with operator_scope(db) as tx:
        return tx.fetchone("SELECT status::text AS s, module FROM config_plan WHERE id = %(i)s", {"i": pid})


def _dev(db, did):
    from mtcontroller.db import operator_scope

    with operator_scope(db) as tx:
        return tx.fetchone("SELECT managed_at, role::text AS role, api_cert_fingerprint AS fp FROM device WHERE id = %(d)s",
                           {"d": did})


INTENT_RAW = {"networks": [
    {"name": "Management", "vlan_id": 99, "purpose": "mgmt", "subnet": "192.168.77.0/24", "gateway": "192.168.77.1"},
    {"name": "Kancelář", "vlan_id": 10, "purpose": "lan"},
    {"name": "Hosté", "vlan_id": 20, "purpose": "hoste"}]}


def _start_takeover(app, db, tid, sid, sw, c=None):
    from test_flow import _device_post, _login

    base = f"/api/admin/tenants/{tid}"
    if c is not None:
        return (c,) + _approve(app, c, base, sw)
    c = _login(app)
    pv = c.get(base + f"/devices/{sw}/takeover").json()
    assert pv["has_intent"] is False and "záměr" in pv["blockers"][0]
    assert c.get(base + f"/sites/{sid}/intent").json()["intent"] is None
    r = c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW)
    assert r.status_code == 200, r.text
    assert c.put(base + f"/sites/{sid}/intent", json_body={"networks": []}).status_code == 400
    r = c.put(base + f"/devices/{sw}/intent", json_body={"ports": {"sfp1": {"mode": "off"}}})
    assert r.status_code == 200, r.text
    pv = c.get(base + f"/devices/{sw}/takeover").json()
    assert pv["blockers"] == [] and pv["classification"]["class"] == "simple", pv
    assert {p["port"]: p["mode"] for p in pv["model"]["ports"]}["sfp1"] == "off"
    return (c,) + _approve(app, c, base, sw)


def _approve(app, c, base, sw):
    from test_flow import _device_post

    r = c.post(base + f"/devices/{sw}/takeover", json_body={})
    assert r.status_code == 201, r.text
    pid = r.json()["plan_id"]
    r = c.post(base + f"/plans/{pid}/approve", json_body={})
    assert r.status_code == 200, r.text
    cid = r.json()["command_id"]
    s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
    assert "backup save" in s and f"api/checkin/bootstrap\\?id={cid}" in s and "reset-configuration keep-users=yes" in s, s
    assert s.index("&status=") < s.index("reset-configuration")  # reset only after the ack
    return pid, cid


def test_takeover_flow():
    from helpers import drop_db
    from test_flow import _device_post

    from mtcontroller import inventory

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c, pid, cid = _start_takeover(app, db, tid, sid, sw)
        base = f"/api/admin/tenants/{tid}"
        # the bootstrap only with the right key and only for a running command
        assert _device_post(app, f"/api/checkin/bootstrap?id={cid}", "spatny-klic").status_code == 401
        assert _device_post(app, f"/api/checkin/bootstrap?id={cid + 99}", "key-SW1").status_code == 404
        b = _device_post(app, f"/api/checkin/bootstrap?id={cid}", "key-SW1").text
        assert "vlan-ids=99" in b and 'comment="mtc-takeover"' in b and "mtc-checkin" in b and "pw-SW1" in b
        assert "********" not in b and 'name="mtc-sstp"' in b
        _ascii(b)
        _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-SW1")
        assert _plan(db, pid)["s"] == "confirming"
        # a call from the old configuration (before the reset) or without a tunnel does not confirm the takeover
        assert "nic k provedeni" in _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up", "tk": 0}).text
        assert "nic k provedeni" in _device_post(app, "/api/checkin", "key-SW1", {"sstp": "down", "tk": 1}).text
        # the bootstrap runs, the tunnel is up, a new REST certificate
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up", "tk": 1, "fp": "cd" * 32}).text
        assert "prevzeti neni aktivni" in s and "backup.backup" not in s
        assert _dev(db, sw)["fp"] == "cd" * 32
        ccid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _device_post(app, f"/api/checkin/ack?id={ccid}&status=done", "key-SW1")
        assert _plan(db, pid)["s"] == "applied"
        d = _dev(db, sw)
        assert d["managed_at"] is not None and d["role"] == "switch"
        assert c.post(base + f"/devices/{sw}/takeover", json_body={}).status_code == 400  # already managed
        # managed device: the inventory matches the model → the reconcile changes nothing
        assert c.put(base + f"/devices/{sw}/intent", json_body={"ports": {}}).status_code == 200
        inventory.store(db, tid, sw, _managed_inv(), [])
        r = c.post(base + f"/sites/{sid}/intent/reconcile", json_body={}).json()
        assert r["devices"][0]["result"] == "ok", r
        # new network = only adding a tagged VLAN → the plan approves itself
        more = dict(INTENT_RAW, networks=INTENT_RAW["networks"] + [{"name": "Kamery", "vlan_id": 30, "purpose": "kamery"}])
        assert c.put(base + f"/sites/{sid}/intent", json_body=more).status_code == 200
        r = c.post(base + f"/sites/{sid}/intent/reconcile", json_body={}).json()
        assert r["devices"][0]["result"] == "auto", r
        assert _plan(db, r["devices"][0]["plan_id"])["s"] == "queued"
        # management of a managed site cannot be changed
        bad = dict(INTENT_RAW, mgmt_native=False)
        assert "management" in c.put(base + f"/sites/{sid}/intent", json_body=bad).json()["detail"]
    finally:
        drop_db(name)


def test_takeover_rollback():
    from helpers import drop_db
    from test_flow import _device_post

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c, pid, cid = _start_takeover(app, db, tid, sid, sw)
        _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-SW1")
        # the bootstrap runs with a new certificate…
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "down", "tk": 1, "fp": "cd" * 32}).text
        assert _dev(db, sw)["fp"] == "cd" * 32
        # …but the tunnel did not come up: the device restored from the backup and reported it
        assert _device_post(app, f"/api/checkin/ack?id={cid}&status=reverted", "key-SW1").text == "ok\n"
        assert _plan(db, pid)["s"] == "rolled_back"
        d = _dev(db, sw)
        assert d["managed_at"] is None and d["fp"] == "ab" * 32  # the original certificate back
        # a confirmation that finds no running takeover on the device (revert without a report) → rolled_back
        from mtcontroller import inventory

        inventory.store(db, tid, sw, copy.deepcopy(INV), [])  # a new inventory after the revert
        c, pid2, cid2 = _start_takeover(app, db, tid, sid, sw, c)
        _device_post(app, f"/api/checkin/ack?id={cid2}&status=done", "key-SW1")
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up", "tk": 1}).text
        ccid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _device_post(app, f"/api/checkin/ack?id={ccid}&status=failed", "key-SW1")
        assert _plan(db, pid2)["s"] == "rolled_back" and _dev(db, sw)["managed_at"] is None
        # revert without a report or confirmation: after the deadline the old configuration calls (without tk) → rolled_back
        from mtcontroller.db import operator_scope

        inventory.store(db, tid, sw, copy.deepcopy(INV), [])
        c, pid3, cid3 = _start_takeover(app, db, tid, sid, sw, c)
        _device_post(app, f"/api/checkin/ack?id={cid3}&status=done", "key-SW1")
        _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"})
        assert _plan(db, pid3)["s"] == "confirming"  # still within the deadline
        with operator_scope(db) as tx:
            tx.execute("UPDATE config_plan SET confirm_deadline = now() - interval '1 minute' WHERE id = %(i)s", {"i": pid3})
        _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"})
        assert _plan(db, pid3)["s"] == "rolled_back"
    finally:
        drop_db(name)


def test_takeover_custom_needs_confirm():
    from helpers import drop_db
    from test_flow import _login

    from mtcontroller import inventory

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        inv = copy.deepcopy(INV)
        inv["fw_nat"] = [{"chain": "srcnat", "action": "masquerade"}]
        inventory.store(db, tid, sw, inv, [])
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW)
        r = c.post(base + f"/devices/{sw}/takeover", json_body={})
        assert r.status_code == 400 and "potvrď" in r.json()["detail"]
        r = c.post(base + f"/devices/{sw}/takeover", json_body={"confirm_custom": True})
        assert r.status_code == 201 and "NAT: 1 pravidel" in r.json()["removed"]
    finally:
        drop_db(name)


def test_takeover_needs_free_space():
    """16MB flash: without space for the backup and bootstrap the takeover is not started (a truncated backup = no revert)."""
    from helpers import drop_db
    from test_flow import _login

    from mtcontroller import inventory

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        low = copy.deepcopy(INV)
        low["resource"] = {**(low.get("resource") or {}), "free-hdd-space": "419430", "total-hdd-space": "16777216"}
        inventory.store(db, tid, sw, low, [])
        pv = c.get(base + f"/devices/{sw}/takeover").json()
        assert any("0.4 MiB volného místa" in b for b in pv["blockers"]), pv["blockers"]
        r = c.post(base + f"/devices/{sw}/takeover", json_body={})
        assert r.status_code == 400 and "volného místa" in r.json()["detail"], r.text
        low["resource"]["free-hdd-space"] = "2097152"
        inventory.store(db, tid, sw, low, [])
        assert not any("volného místa" in b for b in c.get(base + f"/devices/{sw}/takeover").json()["blockers"])
        assert c.post(base + f"/devices/{sw}/takeover", json_body={}).status_code == 201
    finally:
        drop_db(name)
