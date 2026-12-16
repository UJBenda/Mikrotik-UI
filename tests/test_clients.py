from mtcontroller.clients import correlate


def _iface(name, mac):
    return {"name": name, "type": "ether", "mac-address": mac}


def test_client_location_wired_wifi_and_identity():
    # gw (ether1 → sw) ── sw (ether1 uplink, ether5 client, ether8 unmanaged switch) ── ap (wifi)
    gw = {"interfaces": [_iface("ether1", "AA:00:00:00:00:01")],
          "neighbors": [{"interface": "ether1", "mac-address": "BB:00:00:00:00:01", "identity": "sw"}],
          "bridge_hosts": [{"mac-address": "11:11:11:11:11:11", "on-interface": "ether1", "vid": "10", "local": "false"},
                           {"mac-address": "22:22:22:22:22:22", "on-interface": "ether1", "vid": "20", "local": "false"},
                           {"mac-address": "BB:00:00:00:00:01", "on-interface": "ether1", "local": "false"}],
          "dhcp_leases": [{"mac-address": "11:11:11:11:11:11", "address": "10.0.10.50", "host-name": "tiskarna",
                           "status": "bound"},
                          {"mac-address": "33:33:33:33:33:33", "active-address": "10.0.20.7", "host-name": "telefon"}],
          "arp": [{"mac-address": "22:22:22:22:22:22", "address": "10.0.20.9", "complete": "true"}]}
    sw = {"interfaces": [_iface("ether1", "BB:00:00:00:00:01")],
          "neighbors": [{"interface": "ether1", "mac-address": "AA:00:00:00:00:01", "identity": "gw"},
                        {"interface": "ether8", "mac-address": "EE:EE:EE:EE:EE:EE", "identity": "levny-switch"}],
          "bridge_hosts": [{"mac-address": "11:11:11:11:11:11", "on-interface": "ether5", "vid": "10", "local": "false"},
                           {"mac-address": "22:22:22:22:22:22", "on-interface": "ether8", "vid": "20", "local": "false"},
                           {"mac-address": "44:44:44:44:44:44", "on-interface": "ether8", "vid": "20", "local": "false"},
                           {"mac-address": "BB:00:00:00:00:01", "on-interface": "bridge", "local": "true"}]}
    ap = {"interfaces": [_iface("ether1", "CC:00:00:00:00:01")],
          "wifi_clients": [{"interface": "wifi1", "mac-address": "33:33:33:33:33:33", "ssid": "Firma", "signal": "-58"}],
          "bridge_hosts": [{"mac-address": "33:33:33:33:33:33", "on-interface": "wifi1", "vid": "20", "local": "false"}]}
    devs = [{"id": "gw", "identity": "gw"}, {"id": "sw", "identity": "sw"}, {"id": "ap", "identity": "ap"}]
    cl = {c["mac"]: c for c in correlate(devs, {"gw": gw, "sw": sw, "ap": ap})}
    # infrastructure does not show up among clients
    assert "BB:00:00:00:00:01" not in cl
    # a wired client on the switch's edge port, not on the gateway uplink
    assert (cl["11:11:11:11:11:11"]["device"], cl["11:11:11:11:11:11"]["port"]) == ("sw", "ether5")
    assert cl["11:11:11:11:11:11"]["hostname"] == "tiskarna" and cl["11:11:11:11:11:11"]["vlan"] == "10"
    # a client behind an unmanaged switch = the port to that switch
    assert cl["22:22:22:22:22:22"]["port"] == "ether8" and cl["22:22:22:22:22:22"]["ip"] == "10.0.20.9"
    # wifi client: AP, SSID, signal, VLAN from the AP's bridge host table
    w = cl["33:33:33:33:33:33"]
    assert w["device"] == "ap" and w["wifi"]["ssid"] == "Firma" and w["vlan"] == "20" and w["hostname"] == "telefon"


def test_ap_behind_unmanaged_switch_does_not_attract_wired_clients():
    """gw ── sw (ether7) ── [dumb switch + foreign wireless link] ── ap (ether1). Computers hang on the dumb switch.
    The AP sees the whole network via ether1; it does not hear neighbours (MNDP) over the foreign link – still its upward port is not a client port."""
    pcs = ["50:00:00:00:00:01", "50:00:00:00:00:02", "50:00:00:00:00:03"]
    host = lambda mac, port: {"mac-address": mac, "on-interface": port, "local": "false"}  # noqa: E731
    gw = {"interfaces": [_iface("ether1", "AA:00:00:00:00:01")],
          "bridge_hosts": [host("BB:00:00:00:00:01", "ether1"), host("CC:00:00:00:00:01", "ether1")] + [host(m, "ether1") for m in pcs]}
    sw = {"interfaces": [_iface("ether1", "BB:00:00:00:00:01")],
          "bridge_hosts": [host("AA:00:00:00:00:01", "ether1"), host("CC:00:00:00:00:01", "ether7"),
                           host("60:00:00:00:00:09", "ether3")] + [host(m, "ether7") for m in pcs]}
    ap = {"interfaces": [_iface("ether1", "CC:00:00:00:00:01")],
          "wifi_clients": [{"interface": "wifi1", "mac-address": "70:00:00:00:00:07", "ssid": "Firma", "signal": "-60"}],
          # the AP sees the gateway, the switch and all computers on its single ethernet; no neighbours
          "bridge_hosts": [host("AA:00:00:00:00:01", "ether1"), host("BB:00:00:00:00:01", "ether1"), host("60:00:00:00:00:09", "ether1"),
                           host("70:00:00:00:00:07", "wifi1")] + [host(m, "ether1") for m in pcs]}
    devs = [{"id": "ap", "identity": "ap"}, {"id": "gw", "identity": "gw", "role": "gateway"}, {"id": "sw", "identity": "sw"}]
    cl = {c["mac"]: c for c in correlate(devs, {"gw": gw, "sw": sw, "ap": ap})}
    for m in pcs:
        assert (cl[m]["device"], cl[m]["port"]) == ("sw", "ether7"), cl[m]      # not under the AP
        assert cl[m]["shared"] and cl[m]["unmanaged"] and cl[m]["port_clients"] == 3 and not cl[m].get("uncertain")
    assert (cl["60:00:00:00:00:09"]["device"], cl["60:00:00:00:00:09"]["port"]) == ("sw", "ether3")
    assert not cl["60:00:00:00:00:09"]["unmanaged"]
    assert cl["70:00:00:00:00:07"]["device"] == "ap" and cl["70:00:00:00:00:07"]["wifi"]["ssid"] == "Firma"
    assert [c["mac"] for c in cl.values() if c["device"] == "ap"] == ["70:00:00:00:00:07"]   # under the AP only its Wi-Fi client
    # even without a marked gateway: up leads the port behind which the most managed devices are seen
    for d in devs:
        d.pop("role", None)
    cl = {c["mac"]: c for c in correlate(devs, {"gw": gw, "sw": sw, "ap": ap})}
    assert all(cl[m]["device"] != "ap" for m in pcs)
    # the same MAC on the edge port of two devices = uncertain location
    sw2 = {"interfaces": [_iface("ether1", "DD:00:00:00:00:01")], "bridge_hosts": [host("60:00:00:00:00:09", "ether4")]}
    cl = {c["mac"]: c for c in correlate(devs + [{"id": "sw2", "identity": "sw2"}], {"gw": gw, "sw": sw, "ap": ap, "sw2": sw2})}
    assert cl["60:00:00:00:00:09"]["uncertain"] and cl["60:00:00:00:00:09"]["candidates"] == 2


def test_map_inserts_unmanaged_switch_node():
    from mtcontroller import infra

    pc = lambda mac: {"mac": mac, "port": "ether7", "ssid": None}  # noqa: E731
    out = {"nodes": [
        {"id": "gw", "parent": None, "level": 0, "parent_port": None, "clients": []},
        {"id": "sw", "parent": "gw", "level": 1, "parent_port": "ether1",
         "clients": [pc("50:00:00:00:00:01"), pc("50:00:00:00:00:02"), {"mac": "60:00:00:00:00:09", "port": "ether3", "ssid": None}]},
        {"id": "ap", "parent": "sw", "level": 2, "parent_port": "ether7", "uplink_port": "ether1",
         "clients": [{"mac": "70:00:00:00:00:07", "port": "wifi1", "ssid": "Firma"}]},
        {"id": "ap2", "parent": "ap", "level": 3, "parent_port": "wifi2", "clients": []}]}
    assert infra.insert_unmanaged(out) == 1
    n = {x["id"]: x for x in out["nodes"]}
    hub = n["usw-sw-ether7"]
    assert hub["kind"] == "hub" and hub["guess"] and hub["parent"] == "sw" and hub["parent_port"] == "ether7" and hub["level"] == 2
    assert [c["mac"] for c in hub["clients"]] == ["50:00:00:00:00:01", "50:00:00:00:00:02"] and hub["members"] == ["sw", "ap"]
    assert n["ap"]["parent"] == "usw-sw-ether7" and n["ap"]["parent_port"] is None and n["ap"]["level"] == 3 and n["ap2"]["level"] == 4
    assert [c["port"] for c in n["sw"]["clients"]] == ["ether3"] and len(n["ap"]["clients"]) == 1
    assert [x["id"] for x in out["nodes"]][:3] == ["gw", "sw", "usw-sw-ether7"]
    assert infra.insert_unmanaged(out) == 0                                    # the second time there is nothing to insert


def test_wireless_link_is_not_an_unmanaged_switch():
    """ap (wlan1) ≋ sta: a MAC seen only on the AP radio belongs somewhere behind the station – there is no switch in the air."""
    from mtcontroller import infra, unmanaged

    host = lambda mac, port: {"mac-address": mac, "on-interface": port, "local": "false"}  # noqa: E731
    ap = {"interfaces": [_iface("ether1", "AA:00:00:00:00:01"), {"name": "wlan1", "type": "wlan", "mac-address": "AA:00:00:00:00:02"}],
          "wireless_clients": [{"interface": "wlan1", "mac-address": "BB:00:00:00:00:02"}],
          "bridge_hosts": [host("BB:00:00:00:00:02", "wlan1"), host("50:00:00:00:00:01", "wlan1")]}
    sta = {"interfaces": [_iface("ether1", "BB:00:00:00:00:01"), {"name": "wlan1", "type": "wlan", "mac-address": "BB:00:00:00:00:02"}],
           "wireless_clients": [{"interface": "wlan1", "mac-address": "AA:00:00:00:00:02"}], "bridge_hosts": []}
    devs = [{"id": "ap", "identity": "ap", "role": "gateway"}, {"id": "sta", "identity": "sta"}]
    found = correlate(devs, {"ap": ap, "sta": sta})
    cl = {c["mac"]: c for c in found}
    pc = cl["50:00:00:00:00:01"]
    assert (pc["device"], pc["port"]) == ("sta", "?") and pc["uncertain"] and pc["via_link"] and not pc.get("shared"), pc
    assert not pc["wifi"] and not pc["unmanaged"]
    assert unmanaged.detect(found) == {}
    # the same MAC on the station's edge port takes precedence over the radio
    sta["bridge_hosts"] = [host("50:00:00:00:00:01", "ether1")]
    pc = {c["mac"]: c for c in correlate(devs, {"ap": ap, "sta": sta})}["50:00:00:00:00:01"]
    assert (pc["device"], pc["port"]) == ("sta", "ether1") and not pc.get("via_link")
    # map: no unmanaged switch node is inserted on the AP radio, even with two stations
    out = {"nodes": [{"id": "ap", "parent": None, "level": 0, "parent_port": None, "clients": []},
                     {"id": "s1", "parent": "ap", "level": 1, "parent_port": "wlan1", "clients": []},
                     {"id": "s2", "parent": "ap", "level": 1, "parent_port": "wlan1", "clients": []}]}
    assert infra.insert_unmanaged(out, {("ap", "wlan1")}) == 0 and len(out["nodes"]) == 3
    assert infra.insert_unmanaged(out) == 1


def test_unmanaged_detect():
    from mtcontroller import unmanaged

    c = lambda port, **kw: {"device_id": "sw", "port": port, "wifi": None, **kw}  # noqa: E731
    found = unmanaged.detect([c("ether1"), c("ether1"),                               # phone + computer = nothing
                              c("ether2"), c("ether2"), c("ether2"),                  # three clients = switch
                              c("ether3", shared=True),                               # client + managed device
                              c("?", via_link=True, uncertain=True), {"device_id": "ap", "port": "wifi1", "wifi": {"ssid": "x"}}])
    assert found == {("sw", "ether2"): {"clients": 3, "shared": False}, ("sw", "ether3"): {"clients": 1, "shared": True}}
    assert unmanaged.what({"clients": 3, "shared": False}) == "3 klienti"
    assert unmanaged.what({"clients": 1, "shared": True}) == "1 klient a spravované zařízení"


def test_capsman_clients_belong_to_their_ap():
    """With CAPsMAN the client table is on the manager; the client should be assigned to the AP whose radio holds it."""
    devs = [{"id": "gw", "serial": "GW", "identity": "GW"}, {"id": "ap1", "serial": "A1", "identity": "AP-Velin"},
            {"id": "ap2", "serial": "A2", "identity": "AP-Sklad"}]
    invs = {
        "gw": {"interfaces": [{"name": "ether1", "mac-address": "AA:00:00:00:00:01"}],
               # cap-wifi1: the MAC matches the AP-Velin radio; cap-wifi2: the MAC does not match, recognized by the CAP name in the radios
               "wifi": [{"name": "cap-wifi1", "mac-address": "BB:00:00:00:00:01"},
                        {"name": "cap-wifi1-host", "mac-address": "BE:00:00:00:00:99", "master-interface": "cap-wifi1"},
                        {"name": "cap-wifi2", "mac-address": "02:00:00:00:00:77"},
                        {"name": "wifi1", "mac-address": "AA:00:00:00:00:02"}],
               "wifi_radios": [{"interface": "cap-wifi2", "radio-mac": "02:00:00:00:00:78", "bands": "5ghz-ax", "cap": "AP-Sklad@10.0.0.7"},
                               {"interface": "wifi1", "radio-mac": "AA:00:00:00:00:02", "bands": "2ghz-ax"}],
               "wifi_clients": [{"interface": "cap-wifi1", "mac-address": "50:00:00:00:00:01", "ssid": "Firma", "signal": "-55"},
                                {"interface": "cap-wifi1-host", "mac-address": "50:00:00:00:00:02", "ssid": "Hoste", "signal": "-70"},
                                {"interface": "cap-wifi2", "mac-address": "50:00:00:00:00:03", "ssid": "Firma", "signal": "-61"},
                                {"interface": "wifi1", "mac-address": "50:00:00:00:00:04", "ssid": "Firma", "signal": "-40"}]},
        "ap1": {"interfaces": [{"name": "ether1", "mac-address": "BB:00:00:00:00:00"}],
                "wifi": [{"name": "wifi1", "mac-address": "BB:00:00:00:00:01"}],
                "wifi_radios": [{"interface": "wifi1", "radio-mac": "BB:00:00:00:00:01", "bands": "5ghz-ax"}],
                "bridge_hosts": [{"mac-address": "50:00:00:00:00:01", "on-interface": "wifi1", "vid": "20"}]},
        "ap2": {"interfaces": [{"name": "ether1", "mac-address": "CC:00:00:00:00:00"}],
                "wifi": [{"name": "wifi1", "mac-address": "CC:00:00:00:00:01"}]},
    }
    got = {c["mac"]: c for c in correlate(devs, invs)}
    assert (got["50:00:00:00:00:01"]["device"], got["50:00:00:00:00:01"]["port"]) == ("AP-Velin", "wifi1")
    assert got["50:00:00:00:00:01"]["vlan"] == "20" and got["50:00:00:00:00:01"]["wifi"]["signal"] == "-55"
    assert got["50:00:00:00:00:02"]["device"] == "AP-Velin"                 # another SSID on the same radio
    assert got["50:00:00:00:00:03"]["device"] == "AP-Sklad"                 # by the CAP name
    assert (got["50:00:00:00:00:04"]["device"], got["50:00:00:00:00:04"]["port"]) == ("GW", "wifi1")   # the manager's own radio
    # two devices with the same identity: no guessing by name
    devs2 = devs + [{"id": "ap3", "serial": "A3", "identity": "AP-Sklad"}]
    got2 = {c["mac"]: c for c in correlate(devs2, dict(invs, ap3={}))}
    assert got2["50:00:00:00:00:03"]["device"] == "GW"


def test_map_hints_stop_false_unmanaged_switches():
    """Revision 12/2026: the "Unmanaged switches" list contained uplinks (CORE bond1, AP ether1) and ports to directly
    connected managed devices. Cause: MAC tables from a single inventory – a switch does not always see the gateway MAC
    on the uplink and a client that had already expired downstream "hung" only higher up. The map (with memory) knows better."""
    from mtcontroller import unmanaged

    h = lambda mac, port: {"mac-address": mac, "on-interface": port, "local": "false"}  # noqa: E731
    gw = {"interfaces": [_iface("ether4", "AA:00:00:00:00:04")],
          # the gateway sees clients behind the port to COREs; the managed CORE is there too
          "bridge_hosts": [h("C0:00:00:00:00:01", "ether4"), h("D0:00:00:00:00:01", "ether4"), h("BB:00:00:00:00:01", "ether4")]}
    core = {"interfaces": [_iface("bond1", "BB:00:00:00:00:01")],
            # CORE on bond1 does not see the gateway MAC (table without it), only clients from elsewhere in the whole network
            "bridge_hosts": [h("E0:00:00:00:00:0%d" % i, "bond1") for i in range(1, 6)]
            + [h("CC:00:00:00:00:01", "ether17"), h("D0:00:00:00:00:01", "ether17")]}
    lhg = {"interfaces": [_iface("ether1", "CC:00:00:00:00:01")], "bridge_hosts": []}   # it does not see client D0 right now
    devs = [{"id": "gw", "identity": "GW", "role": "gateway"}, {"id": "core", "identity": "CORE01"}, {"id": "lhg", "identity": "LHG"}]
    invs = {"gw": gw, "core": core, "lhg": lhg}
    bad = unmanaged.detect(correlate(devs, invs))
    assert ("core", "bond1") in bad and ("core", "ether17") in bad          # before: false findings
    hints = {"up": {"core": "bond1", "lhg": "ether1"}, "direct": {("gw", "ether4"): "core", ("core", "ether17"): "lhg"},
             "hub": set()}
    cl = {c["mac"]: c for c in correlate(devs, invs, hints)}
    assert cl["D0:00:00:00:00:01"]["uncertain"] and not cl["D0:00:00:00:00:01"].get("shared")
    assert cl["E0:00:00:00:00:01"]["uncertain"]                              # only on the uplink = location uncertain
    assert unmanaged.detect(list(cl.values())) == {}
    # the LHG sees the client on its upward port → the client is between CORE and LHG, so really an unmanaged switch
    lhg["bridge_hosts"] = [h("D0:00:00:00:00:01", "ether1")]
    assert ("core", "ether17") in unmanaged.detect(correlate(devs, invs, hints))
    lhg["bridge_hosts"] = []
    # the map knows of an unmanaged switch between CORE and LHG → the finding stays
    hints["hub"] = {("core", "ether17")}
    assert ("core", "ether17") in unmanaged.detect(correlate(devs, invs, hints))


def test_cable_pair_is_not_an_unmanaged_switch():
    """GW ether4 ↔ CORE01 ether21: each other's only LLDP neighbour → cable; clients that "hang" on GW ether4
    (the CORE01 MAC table does not have them right now) are no reason to draw an unmanaged switch between them."""
    from mtcontroller import infra
    devs = [{"id": "gw", "identity": "GW"}, {"id": "core", "identity": "CORE01"}, {"id": "sw", "identity": "SW"}]
    invs = {
        "gw": {"interfaces": [{"name": "ether4", "mac-address": "D4:01:C3:E1:3B:4B"}],
               "neighbors": [{"interface": "ether4", "mac-address": "38:32:7A:A0:6F:41", "identity": "CORE01"},
                             {"interface": "vlan93-bridge", "mac-address": "38:32:7A:A0:6F:B9", "identity": "CORE02"}]},
        "core": {"interfaces": [{"name": "ether21", "mac-address": "38:32:7A:A0:6F:41"}],
                 "neighbors": [{"interface": "ether21,bridge", "mac-address": "D4:01:C3:E1:3B:4B", "identity": "GW"},
                               {"interface": "ether18", "mac-address": "F4:1E:57:D1:79:D3", "identity": "SW"},
                               {"interface": "ether18", "mac-address": "AA:00:00:00:00:01", "identity": "cizi-ap"}]},
        "sw": {"interfaces": [{"name": "ether16", "mac-address": "F4:1E:57:D1:79:D3"}],
               "neighbors": [{"interface": "ether16", "mac-address": "38:32:7A:A0:6F:44", "identity": "CORE01"}]},
    }
    # core ether18 also sees a foreign AP → a cable is not proven there (there may be a switch)
    assert infra.cable_pairs(devs, invs) == {("gw", "ether4"), ("core", "ether21")}
    pc = lambda mac: {"mac": mac, "port": "ether4", "ssid": None}  # noqa: E731
    out = {"nodes": [
        {"id": "gw", "parent": None, "level": 0, "parent_port": None, "clients": [pc("50:00:00:00:00:01"), pc("50:00:00:00:00:02")]},
        {"id": "core", "parent": "gw", "level": 1, "parent_port": "ether4", "clients": []}]}
    assert infra.insert_unmanaged(out, None, infra.cable_pairs(devs, invs)) == 0
    assert infra.insert_unmanaged(out) == 1                                    # without proof of a cable the estimate stays

    # correlation: a client seen only on GW ether4 (the child does not have it) with a cable hint → uncertain, not an unmanaged switch
    hints = {"up": {"core": "ether21"}, "direct": {("gw", "ether4"): "core"}, "hub": set(), "cable": {("gw", "ether4"), ("core", "ether21")}}
    invs["gw"]["bridge_hosts"] = [{"mac-address": "50:00:00:00:00:0%d" % i, "on-interface": "ether4", "vid": "90"} for i in (1, 2, 3)]
    invs["core"]["bridge_hosts"] = [{"mac-address": "50:00:00:00:00:01", "on-interface": "ether21", "vid": "90"}]
    cl = {c["mac"]: c for c in correlate(devs, invs, hints)}
    assert all(cl["50:00:00:00:00:0%d" % i].get("uncertain") and not cl["50:00:00:00:00:0%d" % i].get("shared") for i in (1, 2, 3))
    hints["cable"] = set()
    assert correlate(devs, invs, hints)[0].get("shared")                       # without proof: a client between them = switch


def test_unmanaged_guess_needs_lasting_shared_clients():
    """A switch estimate only from clients the parent sees on the port and the child upward (shared), several inventories in a row."""
    from mtcontroller import infra

    def tree(clients):
        return {"nodes": [{"id": "gw", "label": "GW", "parent": None, "level": 0, "parent_port": None, "clients": clients},
                          {"id": "sw", "parent": "gw", "level": 1, "parent_port": "ether4", "clients": []}]}
    c = lambda mac, loc, runs: {"mac": mac, "port": "ether4", "ssid": None, "loc": loc, "loc_runs": runs}  # noqa: E731
    # only "hanging" clients (the child does not have them) or shared only briefly → no switch
    assert infra.insert_unmanaged(tree([c("50:00:00:00:00:01", "uncertain", 9), c("50:00:00:00:00:02", "edge", 9)])) == 0
    assert infra.insert_unmanaged(tree([c("50:00:00:00:00:01", "shared", 2)])) == 0
    out = tree([c("50:00:00:00:00:01", "shared", 3), c("50:00:00:00:00:02", "uncertain", 9)])
    assert infra.insert_unmanaged(out) == 1
    hub = next(n for n in out["nodes"] if n.get("guess"))
    assert hub["why"] == {"shared": 1, "kids": 1, "port": "ether4"}


def test_unmanaged_detect_counts_vm_host_once():
    from mtcontroller import unmanaged
    cl = lambda mac, port: {"mac": mac, "device_id": "sw", "port": port}  # noqa: E731
    # a Hyper-V host with three VMs on one port = one client, not a switch
    vm = [cl("00:15:5D:01:A6:0%d" % i, "ether5") for i in range(3)] + [cl("AC:B4:80:2B:7D:A3", "ether5")]
    assert unmanaged.detect(vm) == {}
    # three different physical computers on a port = something branches
    pcs = [cl("AC:B4:80:2B:7D:A%d" % i, "ether6") for i in range(3)]
    assert unmanaged.detect(pcs) == {("sw", "ether6"): {"clients": 3, "shared": False}}
