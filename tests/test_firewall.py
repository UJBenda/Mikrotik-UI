"""Firewall as zone-based: zone matrix from the MikroTik default configuration and exceptions."""

from mtcontroller import firewall

DEFCONF = {
    "if_lists": [{"name": "all", "builtin": "true"}, {"name": "none", "builtin": "true"},
                 {"name": "WAN"}, {"name": "LAN"}],
    "if_list_members": [{"list": "LAN", "interface": "bridge"}, {"list": "WAN", "interface": "ether1"}],
    "fw_filter": [
        {"chain": "input", "action": "accept", "connection-state": "established,related,untracked"},
        {"chain": "input", "action": "drop", "connection-state": "invalid"},
        {"chain": "input", "action": "accept", "protocol": "icmp"},
        {"chain": "input", "action": "accept", "dst-address": "127.0.0.1"},
        {"chain": "input", "action": "drop", "in-interface-list": "!LAN", "comment": "defconf: drop all not coming from LAN"},
        {"chain": "forward", "action": "accept", "ipsec-policy": "in,ipsec"},
        {"chain": "forward", "action": "accept", "ipsec-policy": "out,ipsec"},
        {"chain": "forward", "action": "fasttrack-connection", "connection-state": "established,related"},
        {"chain": "forward", "action": "accept", "connection-state": "established,related,untracked"},
        {"chain": "forward", "action": "drop", "connection-state": "invalid"},
        {"chain": "forward", "action": "drop", "connection-state": "new", "connection-nat-state": "!dstnat",
         "in-interface-list": "WAN", "packets": "1234", "bytes": "99000"},
    ],
    "fw_nat": [{"chain": "srcnat", "action": "masquerade", "out-interface-list": "WAN"},
               {"chain": "dstnat", "action": "dst-nat", "in-interface-list": "WAN", "protocol": "tcp",
                "dst-port": "8443", "to-addresses": "192.168.88.10", "to-ports": "443"}],
}


def test_defconf_matrix():
    a = firewall.analyze(DEFCONF)
    assert a["zones"] == ["WAN", "LAN"]
    m = a["matrix"]
    assert m["LAN"]["WAN"]["decision"] == "allow" and m["LAN"]["WAN"]["rule"] is None  # default accept
    assert m["WAN"]["LAN"]["decision"] == "block" and "dstnat" in m["WAN"]["LAN"]["note"]
    # ipsec rules have no location: they are not an exception of one zone pair, they apply everywhere (general)
    assert m["WAN"]["LAN"]["exceptions"] == [] and a["general"]["forward"] == [5, 6]
    assert a["router"]["WAN"]["decision"] == "block" and a["router"]["LAN"]["decision"] == "allow"
    assert a["router"]["WAN"]["exceptions"] == [] and a["general"]["input"] == [2, 3]  # icmp, 127.0.0.1
    assert a["return_traffic"] == {"forward": True, "input": True} and a["drop_invalid"]["forward"]
    assert a["notes"] == []
    r = {x["index"]: x for x in a["rules"]}
    assert r[10]["packets"] == 1234 and r[10]["summary"] == "z WAN, stav new, NAT !dstnat"
    assert r[5]["summary"] == "ipsec-policy=in,ipsec"
    assert a["nat"][1]["summary"] == "z WAN, tcp/8443, → 192.168.88.10:443"


def test_custom_zone_and_negation():
    inv = dict(DEFCONF, if_lists=DEFCONF["if_lists"] + [{"name": "GUEST"}],
               if_list_members=DEFCONF["if_list_members"] + [{"list": "GUEST", "interface": "vlan30"}],
               fw_filter=DEFCONF["fw_filter"] + [
                   {"chain": "forward", "action": "drop", "in-interface-list": "GUEST", "out-interface-list": "!WAN"},
                   {"chain": "forward", "action": "accept", "in-interface": "vlan30", "protocol": "udp", "dst-port": "53"},
                   {"chain": "forward", "action": "drop", "disabled": "true", "in-interface-list": "LAN"}])
    a = firewall.analyze(inv)
    m = a["matrix"]
    assert m["GUEST"]["LAN"]["decision"] == "block" and m["GUEST"]["WAN"]["decision"] == "allow"
    assert m["LAN"]["GUEST"]["decision"] == "allow"  # a disabled rule does not count
    assert m["GUEST"]["WAN"]["exceptions"] == [12] and m["LAN"]["WAN"]["exceptions"] == []  # udp/53 only from vlan30
    r = {x["index"]: x for x in a["rules"]}
    assert r[12]["src_zones"] == ["GUEST"] and r[12]["dst_zones"] is None and r[5]["src_zones"] is None


def test_missing_return_traffic_note_and_no_data():
    inv = dict(DEFCONF, fw_filter=[{"chain": "forward", "action": "drop", "in-interface-list": "WAN"}])
    a = firewall.analyze(inv)
    assert any("návratového" in n for n in a["notes"]) and any("invalid" in n for n in a["notes"])
    assert firewall.analyze({}) is None


def test_zone_by_address_list_and_interface():
    """A rule binds to a zone by an interface list, interface, address and address-list; a zone without IP only by interface."""
    inv = {
        "if_lists": [{"name": "WAN"}, {"name": "LAN"}, {"name": "MNG"}, {"name": "GREGOR"}],
        "if_list_members": [{"list": "WAN", "interface": "ether1"}, {"list": "LAN", "interface": "vlan90"},
                            {"list": "MNG", "interface": "vlan93"}, {"list": "GREGOR", "interface": "vlan92"}],
        "addresses": [{"address": "192.168.90.1/24", "interface": "vlan90"}, {"address": "192.168.93.1/24", "interface": "vlan93"},
                      {"address": "81.2.3.4/30", "interface": "ether1"}],                    # vlan92 (GREGOR) has no address
        "routes_default": [{"gateway": "81.2.3.5", "immediate-gw": "81.2.3.5%ether1"}],
        "fw_addrlists": [{"list": "servery", "address": "192.168.93.10"}, {"list": "servery", "address": "192.168.93.11"},
                         {"list": "lan-cela", "address": "192.168.90.0/24"}, {"list": "vypnuty", "address": "192.168.90.5", "disabled": "true"}],
        "fw_filter": [
            {"chain": "forward", "action": "accept", "connection-state": "established,related"},
            {"chain": "forward", "action": "accept", "protocol": "icmp"},                                        # 1 general
            {"chain": "forward", "action": "accept", "src-address": "192.168.90.0/24", "dst-address": "192.168.93.10",
             "protocol": "tcp", "dst-port": "443"},                                                           # 2 LAN → MNG
            {"chain": "forward", "action": "accept", "src-address-list": "servery", "out-interface-list": "WAN"},  # 3 part MNG → WAN
            {"chain": "forward", "action": "drop", "src-address-list": "lan-cela", "dst-address": "192.168.93.0/24"},  # 4 LAN → MNG all
            {"chain": "forward", "action": "accept", "in-interface": "vlan92", "dst-address": "8.8.8.8"},        # 5 GREGOR → internet
            {"chain": "forward", "action": "drop", "in-interface": "vlan92"},                                    # 6 GREGOR → all
            {"chain": "forward", "action": "accept", "src-address-list": "neznamy", "protocol": "udp"},          # 7 unknown list
            {"chain": "forward", "action": "drop", "in-interface-list": "!WAN", "out-interface-list": "!WAN", "disabled": "true"},
        ],
    }
    a = firewall.analyze(inv)
    m = a["matrix"]
    assert a["subnets"]["GREGOR"] == [] and a["subnets"]["LAN"] == ["192.168.90.0/24"]
    assert a["general"]["forward"] == [1]
    # LAN → MNG: exception tcp/443 to one server, then deny of the whole pair by addresses (they cover both zones fully)
    assert m["LAN"]["MNG"] == {"decision": "block", "rule": 4, "exceptions": [2], "note": None}
    assert m["LAN"]["WAN"]["exceptions"] == [7] and m["LAN"]["WAN"]["rule"] is None
    # MNG → WAN: the list "servery" is only part of the zone → an exception, not a decision
    assert m["MNG"]["WAN"]["exceptions"] == [3, 7] and m["MNG"]["WAN"]["decision"] == "allow"
    assert 3 not in m["LAN"]["WAN"]["exceptions"] and 3 not in m["MNG"]["LAN"]["exceptions"]
    # a zone without an address is recognized by the interface; 8.8.8.8 is in no local subnet → belongs to the internet
    assert m["GREGOR"]["WAN"] == {"decision": "block", "rule": 6, "exceptions": [5], "note": None}
    assert m["GREGOR"]["LAN"] == {"decision": "block", "rule": 6, "exceptions": [], "note": None}
    assert m["MNG"]["GREGOR"]["exceptions"] == [7]
    r = {x["index"]: x for x in a["rules"]}
    assert r[2]["src_zones"] == ["LAN"] and r[2]["dst_zones"] == ["MNG"] and r[5]["dst_zones"] == ["WAN"]
    assert r[8]["disabled"] and r[3]["summary"] == "do WAN, zdroj ∈ servery"
    # without an address list inventory a rule with a list is taken as a possible exception everywhere (nothing hides)
    b = firewall.analyze({k: v for k, v in inv.items() if k != "fw_addrlists"})
    assert 3 in b["matrix"]["LAN"]["WAN"]["exceptions"] and b["matrix"]["LAN"]["MNG"]["rule"] is None


def _zones3(**over):
    """Default configuration + zone GUEST (vlan30) + subnet addresses."""
    inv = dict(DEFCONF, if_lists=DEFCONF["if_lists"] + [{"name": "GUEST"}],
               if_list_members=DEFCONF["if_list_members"] + [{"list": "GUEST", "interface": "vlan30"}],
               addresses=[{"address": "192.168.88.1/24", "interface": "bridge"}, {"address": "192.168.30.1/24", "interface": "vlan30"},
                          {"address": "81.2.3.4/29", "interface": "ether1"}],
               routes_default=[{"gateway": "81.2.3.5", "immediate-gw": "81.2.3.5%ether1"}])
    inv.update(over)
    return inv


def test_port_forward_accept_is_exception_not_open_zone():
    # "allow forwarded ports" (connection-nat-state=dstnat) does not open the whole WAN → LAN zone
    fw = DEFCONF["fw_filter"][:10] + [
        {"chain": "forward", "action": "accept", "connection-nat-state": "dstnat", "in-interface-list": "WAN"},
        {"chain": "forward", "action": "drop", "in-interface-list": "WAN"}]
    a = firewall.analyze(dict(DEFCONF, fw_filter=fw))
    c = a["matrix"]["WAN"]["LAN"]
    assert c["decision"] == "block" and c["rule"] == 11 and c["exceptions"] == [10]
    assert {r["index"]: r["kind"] for r in a["rules"]}[10] == "cond"


def test_custom_chains_are_followed():
    fw = DEFCONF["fw_filter"][:10] + [
        {"chain": "forward", "action": "jump", "jump-target": "guest", "in-interface-list": "GUEST"},
        {"chain": "forward", "action": "drop", "in-interface-list": "WAN", "connection-nat-state": "!dstnat"},
        {"chain": "guest", "action": "accept", "out-interface-list": "WAN"},
        {"chain": "guest", "action": "accept", "protocol": "udp", "dst-port": "53"},
        {"chain": "guest", "action": "drop"}]
    a = firewall.analyze(_zones3(fw_filter=fw))
    m = a["matrix"]
    assert m["GUEST"]["WAN"]["decision"] == "allow" and m["GUEST"]["WAN"]["rule"] == 12
    # a drop without a location in the guest chain applies only to guests (the jump is bound to GUEST)
    assert m["GUEST"]["LAN"]["decision"] == "block" and m["GUEST"]["LAN"]["rule"] == 14 and m["GUEST"]["LAN"]["exceptions"] == [13]
    assert m["LAN"]["GUEST"]["decision"] == "allow" and m["LAN"]["GUEST"]["rule"] is None
    assert m["WAN"]["LAN"]["decision"] == "block" and m["WAN"]["LAN"]["rule"] == 11
    assert 13 not in a["general"]["forward"]
    r = {x["index"]: x for x in a["rules"]}
    assert r[14]["src_zones"] is None and r[12]["dst_zones"] == ["WAN"] and r[10]["kind"] == "jump"


def test_unconditional_jump_return_and_conditional_jump():
    # the whole forward in its own chain: replies, invalid and general rules count from there
    fw = [{"chain": "forward", "action": "jump", "jump-target": "fw"},
          {"chain": "forward", "action": "drop", "in-interface-list": "WAN"},
          {"chain": "fw", "action": "accept", "connection-state": "established,related"},
          {"chain": "fw", "action": "drop", "connection-state": "invalid"},
          {"chain": "fw", "action": "accept", "protocol": "icmp"},
          {"chain": "fw", "action": "return", "in-interface-list": "WAN"},
          {"chain": "fw", "action": "jump", "jump-target": "smb", "protocol": "tcp", "dst-port": "445"},
          {"chain": "fw", "action": "accept", "in-interface-list": "LAN"},
          {"chain": "smb", "action": "drop", "out-interface-list": "WAN"}]
    a = firewall.analyze(dict(DEFCONF, fw_filter=fw))
    assert a["return_traffic"]["forward"] and a["drop_invalid"]["forward"] and a["general"]["forward"] == [4, 6]
    m = a["matrix"]
    # WAN: return from the fw chain → back to forward, where drop 1 decides
    assert m["WAN"]["LAN"]["decision"] == "block" and m["WAN"]["LAN"]["rule"] == 1
    # LAN → WAN: a conditional jump into smb is an exception including the rule inside; accept 7 decides
    assert m["LAN"]["WAN"] == {"decision": "allow", "rule": 7, "exceptions": [6, 8], "note": None}
    assert m["LAN"]["LAN"]["exceptions"] == [] and m["LAN"]["LAN"]["rule"] == 7
    assert "Ve forward chybí" not in " ".join(a["notes"])
    # a jump loop does not stall the analysis
    loop = [{"chain": "forward", "action": "jump", "jump-target": "a"}, {"chain": "a", "action": "jump", "jump-target": "b"},
            {"chain": "b", "action": "jump", "jump-target": "a"}, {"chain": "forward", "action": "drop", "in-interface-list": "WAN"}]
    assert firewall.analyze(dict(DEFCONF, fw_filter=loop))["matrix"]["WAN"]["LAN"]["rule"] == 3


def test_states_list_composition_and_pppoe_wan():
    fw = [{"chain": "forward", "action": "accept", "connection-state": "established,invalid"},     # not new connections
          {"chain": "forward", "action": "drop", "connection-state": "!established,related", "in-interface-list": "WAN"},
          {"chain": "forward", "action": "drop", "in-interface-list": "INTERNAL", "out-interface-list": "INTERNAL"},
          {"chain": "forward", "action": "accept", "src-address": "8.8.8.8"}]
    inv = _zones3(fw_filter=fw, if_lists=DEFCONF["if_lists"] + [{"name": "GUEST"}, {"name": "INTERNAL", "include": "LAN,GUEST"}])
    a = firewall.analyze(inv)
    m = a["matrix"]
    assert m["WAN"]["LAN"]["decision"] == "block" and m["WAN"]["LAN"]["rule"] == 1
    assert m["GUEST"]["LAN"]["rule"] == 2 and m["LAN"]["GUEST"]["rule"] == 2 and m["LAN"]["WAN"]["rule"] is None
    assert a["members"]["INTERNAL"] == ["bridge", "vlan30"]
    assert {r["index"]: r["kind"] for r in a["rules"]}[0] == "skip"
    # gateway as an interface name (PPPoE): an address from the internet belongs to the WAN zone
    pp = _zones3(fw_filter=[fw[3]], if_list_members=[{"list": "LAN", "interface": "bridge"}, {"list": "WAN", "interface": "pppoe-out1"},
                                                     {"list": "GUEST", "interface": "vlan30"}],
                 routes_default=[{"gateway": "pppoe-out1"}])
    assert {x["index"]: x for x in firewall.analyze(pp)["rules"]}[0]["src_zones"] == ["WAN"]
    # exclude removes members
    ex = _zones3(if_lists=DEFCONF["if_lists"] + [{"name": "GUEST"}, {"name": "INTERNAL", "include": "LAN,GUEST", "exclude": "GUEST"}])
    assert firewall.analyze(ex)["members"]["INTERNAL"] == ["bridge"]


def test_unscoped_conditional_jump_is_general_not_exception_everywhere():
    # the common pattern "jump icmp protocol=icmp": must not add exceptions into every matrix cell
    fw = DEFCONF["fw_filter"][:10] + [
        {"chain": "forward", "action": "jump", "jump-target": "icmp", "protocol": "icmp"},
        {"chain": "forward", "action": "drop", "in-interface-list": "WAN", "connection-nat-state": "!dstnat"},
        {"chain": "icmp", "action": "accept", "protocol": "icmp", "icmp-options": "8:0"},
        {"chain": "icmp", "action": "drop", "out-interface-list": "GUEST"},
        {"chain": "icmp", "action": "drop"}]
    a = firewall.analyze(_zones3(fw_filter=fw))
    m = a["matrix"]
    assert 10 in a["general"]["forward"]
    assert m["LAN"]["WAN"]["exceptions"] == [] and m["GUEST"]["LAN"]["exceptions"] == []
    assert m["LAN"]["GUEST"]["exceptions"] == [10, 13]      # only a rule inside that determines the location by itself
    assert m["WAN"]["LAN"]["rule"] == 11
