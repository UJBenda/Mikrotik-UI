"""Gateway uplinks and routing: analysis from the inventory (read-only)."""
from __future__ import annotations

import copy

from mtcontroller import inventory, wanconf
from test_firewall import DEFCONF


def _codes(a: dict) -> dict[str, dict]:
    return {f["code"]: f for f in a["findings"]}


ONE = dict(copy.deepcopy(DEFCONF),
           interfaces=[{"name": "ether1", "type": "ether", "running": "true"}, {"name": "bridge", "type": "bridge", "running": "true"}],
           addresses=[{"address": "81.2.3.4/29", "interface": "ether1", "network": "81.2.3.0"},
                      {"address": "192.168.88.1/24", "interface": "bridge", "network": "192.168.88.0"}],
           dhcp_client=[{"interface": "ether1", "status": "bound", "gateway": "81.2.3.5", "address": "81.2.3.4/29"}],
           routes_default=[{"dst-address": "0.0.0.0/0", "gateway": "81.2.3.5", "immediate-gw": "81.2.3.5%ether1",
                            "distance": "1", "active": "true", "dynamic": "true"}],
           routes_static=[], routing_rules=[], routing_tables=[{"name": "main", "fib": "true"}], fw_mangle=[], netwatch=[],
           dns=[{"servers": "", "dynamic-servers": "81.2.3.1"}])


def two(**over) -> dict:
    """Two DHCP uplinks: ether1 primary (distance 1), ether2 backup (distance 2), both in the WAN list."""
    inv = copy.deepcopy(ONE)
    inv["interfaces"].append({"name": "ether2", "type": "ether", "running": "true"})
    inv["addresses"].append({"address": "10.7.0.20/24", "interface": "ether2", "network": "10.7.0.0"})
    inv["if_list_members"].append({"list": "WAN", "interface": "ether2"})
    inv["dhcp_client"].append({"interface": "ether2", "status": "bound", "gateway": "10.7.0.1", "address": "10.7.0.20/24",
                               "use-peer-dns": "no"})
    inv["routes_default"].append({"dst-address": "0.0.0.0/0", "gateway": "10.7.0.1", "immediate-gw": "10.7.0.1%ether2",
                                  "distance": "2", "active": "false", "dynamic": "true"})
    inv.update(over)
    return inv


def test_single_wan_defconf():
    a = wanconf.analyze(ONE)
    assert a["mode"] == "single" and a["active"] == "ether1" and a["order"] == ["ether1"]
    w = a["wans"][0]
    assert (w["name"], w["kind"], w["address"], w["gateway"], w["up"], w["role"], w["watch"]) == \
        ("ether1", "dhcp", "81.2.3.4", "81.2.3.5", True, "active", "link")
    assert w["nat"] == [0] and a["findings"] == [] and a["partial"] == []
    assert wanconf.analyze({}) is None
    # an older inventory without the new sections: the analysis works, it only reports what is missing
    old = {k: v for k, v in ONE.items() if k not in ("routes_static", "routing_rules", "fw_mangle", "netwatch")}
    assert wanconf.analyze(old)["partial"] == ["routes_static", "routing_rules", "fw_mangle", "netwatch"]


def test_failover_without_watch_and_peer_dns():
    a = wanconf.analyze(two())
    assert a["mode"] == "failover" and a["order"] == ["ether1", "ether2"] and a["active"] == "ether1"
    roles = {w["name"]: (w["role"], w["distance"], w["watch"]) for w in a["wans"]}
    assert roles == {"ether1": ("active", 1, "link"), "ether2": ("backup", 2, "link")}
    c = _codes(a)
    assert set(c) == {"no_watch", "peer_dns", "reply_path"}
    assert "ether2" in c["no_watch"]["text"] and c["no_watch"]["wan"] == "ether1"
    assert c["peer_dns"]["wan"] == "ether1"
    # the port forward accepts connections from the WAN list, so also on the backup ether2
    assert c["reply_path"]["wan"] == "ether2" and c["reply_path"]["index"] == 1
    # a connection mark by the incoming uplink returns replies correctly; fixed DNS servers do not matter
    fixed = two(fw_mangle=[{"chain": "prerouting", "action": "mark-connection", "in-interface": "ether2",
                            "new-connection-mark": "wan2"}], dns=[{"servers": "9.9.9.9"}])
    assert set(_codes(wanconf.analyze(fixed))) == {"no_watch"}


def test_gateway_check_recursive_and_netwatch():
    inv = two()
    inv["routes_default"][0]["check-gateway"] = "ping"
    assert _codes(wanconf.analyze(inv))["gateway_only"]["wan"] == "ether1"
    # recursive route: default route via 1.1.1.1, reached by a /32 via the provider gateway
    rec = two(routes_static=[{"dst-address": "1.1.1.1/32", "gateway": "81.2.3.5", "scope": "10"}])
    rec["routes_default"][0] = {"dst-address": "0.0.0.0/0", "gateway": "1.1.1.1", "immediate-gw": "81.2.3.5%ether1",
                                "distance": "1", "active": "true", "check-gateway": "ping", "target-scope": "11"}
    a = wanconf.analyze(rec)
    w1 = a["wans"][0]
    assert (w1["name"], w1["watch"], w1["watch_target"]) == ("ether1", "recursive", "1.1.1.1")
    assert a["defaults"][0]["recursive"] and "no_watch" not in _codes(a) and "gateway_only" not in _codes(a)
    # an inactive recursive route has no immediate-gw – the uplink is found via the helper route
    rec["routes_default"][0].update({"immediate-gw": "", "active": "false"})
    assert wanconf.analyze(rec)["defaults"][0]["wan"] == "ether1"
    # Netwatch with a script without a forced path measures whichever uplink is active at the moment
    nw = two(netwatch=[{"host": "9.9.9.9", "type": "icmp", "status": "up", "scripts": {"down": ["route", "log"], "up": ["route"]}}])
    c = _codes(wanconf.analyze(nw))
    assert "probe_unpinned" in c and "no_watch" not in c and c["probe_unpinned"]["probe"] == 0
    # a target held by a /32 route on ether1 = internet monitoring on the primary uplink
    nw["routes_static"] = [{"dst-address": "9.9.9.9/32", "gateway": "81.2.3.5"}]
    a = wanconf.analyze(nw)
    assert a["probes"][0]["wan"] == "ether1" and a["probes"][0]["pinned"] == "route" and a["probes"][0]["acts"] == ["route"]
    assert a["wans"][0]["watch"] == "netwatch" and not {"probe_unpinned", "no_watch"} & set(_codes(a))
    # the probe target is the router's DNS server
    nw["dns"] = [{"servers": "9.9.9.9"}]
    assert "probe_is_dns" in _codes(wanconf.analyze(nw))
    # a target in a connected network (provider gateway) always goes over its uplink
    gwp = wanconf.analyze(two(netwatch=[{"host": "10.7.0.1", "scripts": {"down": ["log"]}}]))["probes"][0]
    assert (gwp["wan"], gwp["pinned"]) == ("ether2", "connected")
    # a probe to an internal server with a script is not uplink monitoring – not reported as "measures the active uplink"
    srv = wanconf.analyze(two(netwatch=[{"host": "192.168.88.10", "scripts": {"down": ["route"]}}]))
    assert srv["probes"][0]["internal"] and "probe_unpinned" not in _codes(srv) and "no_watch" in _codes(srv)
    # a probe with only logging switches nothing
    log = two(netwatch=[{"host": "9.9.9.9", "scripts": {"down": ["log"]}}])
    assert "no_watch" in _codes(wanconf.analyze(log))


def test_nat_missing_on_backup_and_ecmp():
    inv = two(fw_nat=[{"chain": "srcnat", "action": "masquerade", "out-interface": "ether1"}])
    c = _codes(wanconf.analyze(inv))
    assert c["no_nat"]["wan"] == "ether2" and c["no_nat"]["severity"] == "critical"
    eq = two()
    eq["routes_default"][1]["distance"] = "1"
    a = wanconf.analyze(eq)
    assert a["mode"] == "balance" and "ecmp" in _codes(a)
    assert {w["name"] for w in a["wans"] if w["nat"] == [0]} == {"ether1", "ether2"}


def test_policy_rules_tables():
    inv = two(routing_tables=[{"name": "main", "fib": "true"}, {"name": "via-wan2", "fib": "true"}, {"name": "dead", "fib": "false"}])
    inv["addresses"].append({"address": "192.168.30.1/24", "interface": "vlan30", "network": "192.168.30.0"})
    inv["routes_default"].append({"dst-address": "0.0.0.0/0", "gateway": "10.7.0.1", "immediate-gw": "10.7.0.1%ether2",
                                  "distance": "1", "active": "true", "dynamic": "true", "routing-table": "via-wan2"})
    inv["dhcp_client_tables"] = [{"interface": "ether2", "default-route-tables": "main:2,via-wan2:1"}]
    inv["routing_rules"] = [{"src-address": "192.168.30.0/24", "action": "lookup-only-in-table", "table": "via-wan2"},
                            {"src-address": "192.168.40.0/24", "action": "lookup", "table": "dead"},
                            {"src-address": "192.168.50.0/24", "action": "lookup", "table": "nowhere"}]
    a = wanconf.analyze(inv)
    p = a["policies"][0]
    assert (p["kind"], p["who"], p["table"], p["fallback"]) == ("rule", "src-address=192.168.30.0/24", "via-wan2", False)
    assert p["path"] == [{"wan": "ether2", "distance": 1, "active": True}]
    assert a["wans"][1]["route_tables"] == "main:2,via-wan2:1"
    c = {(f["code"], f.get("index")) for f in a["findings"]}
    assert {("no_backup", 0), ("local_in_table", 0), ("table_no_fib", 1), ("table_missing", 2)} <= c
    # a rule for internal destinations before it returns inter-VLAN traffic to the main table; backup in the table = no finding
    inv["routing_rules"] = [{"dst-address": "192.168.0.0/16", "action": "lookup-only-in-table", "table": "main"},
                            inv["routing_rules"][0]]
    inv["routes_default"].append({"dst-address": "0.0.0.0/0", "gateway": "81.2.3.5", "distance": "2",
                                  "routing-table": "via-wan2"})
    a = wanconf.analyze(inv)
    assert a["policies"][1]["path"] == [{"wan": "ether2", "distance": 1, "active": True}, {"wan": "ether1", "distance": 2, "active": False}]
    assert not {"no_backup", "local_in_table"} & set(_codes(a))
    # a table without a default route: only in it = no internet, with "lookup" = follows the main one
    empty = two(routing_tables=[{"name": "t1", "fib": "true"}],
                routing_rules=[{"src-address": "192.168.30.0/24", "action": "lookup-only-in-table", "table": "t1"},
                               {"interface": "vlan40", "action": "lookup", "table": "t1"}])
    c = {(f["code"], f.get("index")) for f in wanconf.analyze(empty)["findings"]}
    assert ("table_empty", 0) in c and ("table_unused", 1) in c


def test_mangle_marks_fasttrack():
    inv = two(routing_tables=[{"name": "main", "fib": "true"}, {"name": "to-wan2", "fib": "true"}],
              fw_mangle=[{"chain": "prerouting", "action": "mark-routing", "src-address": "192.168.88.50",
                          "new-routing-mark": "to-wan2", "passthrough": "no"}])
    inv["routes_default"].append({"dst-address": "0.0.0.0/0", "gateway": "10.7.0.1", "routing-table": "to-wan2",
                                  "distance": "1", "active": "true"})
    a = wanconf.analyze(inv)
    p = a["policies"][0]
    assert (p["kind"], p["table"], p["fallback"], p["path"][0]["wan"]) == ("mangle", "to-wan2", True, "ether2")
    c = _codes(a)
    assert c["fasttrack_marks"]["index"] == 7 and "to-wan2" in c["fasttrack_marks"]["text"]
    assert c["local_in_table"]["section"] == "fw_mangle"
    # internal destinations excluded and FastTrack only for unmarked connections = fine
    inv["fw_mangle"][0]["dst-address-type"] = "!local"
    inv["fw_filter"][7]["connection-mark"] = "no-mark"
    assert not {"fasttrack_marks", "local_in_table"} & set(_codes(wanconf.analyze(inv)))


def test_pppoe_and_down_link():
    inv = copy.deepcopy(ONE)
    inv["interfaces"].append({"name": "pppoe-out1", "type": "pppoe-out", "running": "true"})
    inv["addresses"].append({"address": "100.65.1.7/32", "interface": "pppoe-out1", "network": "100.65.0.1", "dynamic": "true"})
    inv["pppoe_client"] = [{"name": "pppoe-out1", "interface": "ether2", "running": "true", "use-peer-dns": "no"}]
    inv["if_list_members"].append({"list": "WAN", "interface": "pppoe-out1"})
    inv["routes_default"] = [{"dst-address": "0.0.0.0/0", "gateway": "pppoe-out1", "distance": "1", "active": "true", "dynamic": "true"},
                             {"dst-address": "0.0.0.0/0", "gateway": "81.2.3.5", "distance": "5", "active": "false"}]
    inv["dhcp_client"][0]["status"] = "searching..."
    a = wanconf.analyze(inv)
    w = {x["name"]: x for x in a["wans"]}
    assert a["order"] == ["pppoe-out1", "ether1"] and a["active"] == "pppoe-out1"
    assert (w["pppoe-out1"]["kind"], w["pppoe-out1"]["port"], w["pppoe-out1"]["gateway"], w["pppoe-out1"]["address"]) == \
        ("pppoe", "ether2", "100.65.0.1", "100.65.1.7")
    assert w["ether1"]["up"] is False
    c = _codes(a)
    assert c["wan_down"]["wan"] == "ether1" and c["wan_down"]["severity"] == "info"


def test_netwatch_script_source_is_not_stored():
    rows = inventory._netwatch_scripts([{"host": "1.1.1.1", "type": "icmp", "loss-percent": "0",
                                         "down-script": '/ip route disable [find comment="wan1"]\n'
                                                        '/ip firewall connection remove [find]\n'
                                                        '/tool fetch url="https://api.telegram.org/botTAJNE/send"',
                                         "up-script": ":log info up", "test-script": ""}])
    assert rows == [{"host": "1.1.1.1", "type": "icmp", "loss-percent": "0",
                     "scripts": {"down": ["route", "flush", "notify"], "up": ["log"]}}]
    assert "TAJNE" not in repr(rows)
    assert all(s.name == "netwatch" or "netwatch" not in s.path for s in inventory.SECTIONS)


def test_no_false_alarms_routed_link_and_destination_lists():
    routed = copy.deepcopy(ONE)
    routed["fw_nat"] = []
    routed["addresses"][0] = {"address": "10.255.0.2/30", "interface": "ether1", "network": "10.255.0.0"}
    routed["dhcp_client"][0]["address"] = "10.255.0.2/30"
    assert _codes(wanconf.analyze(routed))["no_nat"]["severity"] == "warning"
    public = copy.deepcopy(ONE)
    public["fw_nat"] = []
    assert _codes(wanconf.analyze(public))["no_nat"]["severity"] == "critical"
    # a mark only for listed destinations does not concern the internal networks
    inv = two(routing_tables=[{"name": "t2", "fib": "true"}], fw_mangle=[
        {"chain": "prerouting", "action": "mark-routing", "dst-address-list": "streaming", "in-interface-list": "LAN",
         "new-routing-mark": "t2"}])
    inv["routes_default"].append({"dst-address": "0.0.0.0/0", "gateway": "10.7.0.1", "routing-table": "t2", "distance": "1"})
    assert "local_in_table" not in _codes(wanconf.analyze(inv))


def test_api_site_wan():
    from helpers import drop_db
    from mtcontroller.db import operator_scope
    from test_flow import _login
    from test_modules import _adopted, _env

    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        U = f"/api/admin/tenants/{tid}/sites/{sid}/wan"
        assert c.get(U).json() == {"gateway": None, "analysis": None}
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.2", "gw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": str(gw)})
        r = c.get(U).json()
        assert r["gateway"]["id"] == str(gw) and r["analysis"] is None
        inv = two()
        with operator_scope(db) as tx:
            for sec in wanconf.SECTIONS:
                if sec in inv:
                    tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                                  ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
                               {"t": str(tid), "d": str(gw), "s": sec, "v": inv[sec]})
        a = c.get(U).json()["analysis"]
        assert a["mode"] == "failover" and a["order"] == ["ether1", "ether2"] and a["partial"] == []
        assert {f["code"] for f in a["findings"]} == {"no_watch", "peer_dns", "reply_path"}
        assert c.get(f"/api/admin/tenants/{tid}/sites/00000000-0000-4000-8000-000000000000/wan").status_code == 404
    finally:
        drop_db(name)
