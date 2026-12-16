"""Site STP: root bridge, blocked ports, STP off on a bridge with multiple links."""

from mtcontroller import inventory, ports, stp
from mtcontroller.rosapi import RosApiError

CORE, ACC, LEG = "c1", "a1", "l1"
DEVS = [{"id": CORE, "serial": "S1", "identity": "core"}, {"id": ACC, "serial": "S2", "identity": "access 1"},
        {"id": LEG, "serial": "S3", "identity": "legacy"}]


def _invs(core_root_mac="48:A9:8A:00:00:01"):
    return {
        CORE: {
            "interfaces": [{"name": "bridge", "type": "bridge", "mac-address": "48:A9:8A:00:00:01"},
                           {"name": "ether1", "mac-address": "48:A9:8A:00:00:02"}],
            "bridges": [{"name": "bridge", "protocol-mode": "rstp"}],
            "bridge_ports": [{"bridge": "bridge", "interface": "ether2"}, {"bridge": "bridge", "interface": "ether3"}],
            "stp_bridges": [{"name": "bridge", "root-bridge": "true", "root-bridge-id": f"0x8000.{core_root_mac}",
                             "current-mac-address": "48:A9:8A:00:00:01"}],
            "stp_ports": [{"interface": "ether2", "bridge": "bridge", "role": "designated-port", "forwarding": "true"},
                          {"interface": "ether3", "bridge": "bridge", "role": "designated-port", "forwarding": "true"}],
            "neighbors": [{"interface": "ether2", "mac-address": "48:A9:8A:00:00:10"},
                          {"interface": "ether3", "mac-address": "48:A9:8A:00:00:20"}],
        },
        ACC: {
            "interfaces": [{"name": "bridge", "type": "bridge", "mac-address": "48:A9:8A:00:00:10"}],
            "bridges": [{"name": "bridge", "protocol-mode": "rstp"}],
            "bridge_ports": [{"bridge": "bridge", "interface": "ether1"}, {"bridge": "bridge", "interface": "ether2"}],
            "stp_bridges": [{"name": "bridge", "root-bridge": "false", "root-bridge-id": f"0x8000.{core_root_mac}",
                             "root-port": "ether1", "root-path-cost": "10"}],
            "stp_ports": [{"interface": "ether1", "bridge": "bridge", "role": "root-port", "forwarding": "true"},
                          {"interface": "ether2", "bridge": "bridge", "role": "alternate-port", "forwarding": "false",
                           "edge-port": "false"}],
            "neighbors": [{"interface": "ether1", "mac-address": "48:A9:8A:00:00:01"},
                          {"interface": "ether2", "mac-address": "48:A9:8A:00:00:20"}],
        },
        LEG: {
            "interfaces": [{"name": "br-lan", "type": "bridge", "mac-address": "48:A9:8A:00:00:20"}],
            "bridges": [{"name": "br-lan", "protocol-mode": "none"}],
            "bridge_ports": [{"bridge": "br-lan", "interface": "ether1"}, {"bridge": "br-lan", "interface": "ether2"},
                             {"bridge": "br-lan", "interface": "ether5"}],
            "neighbors": [{"interface": "ether1", "mac-address": "48:A9:8A:00:00:02"},
                          {"interface": "ether2", "mac-address": "48:A9:8A:00:00:10"},
                          {"interface": "ether5", "mac-address": "AA:BB:CC:00:00:01"}],
        },
    }


def test_root_blocked_and_loop_risk():
    s = stp.site_stp(DEVS, _invs())
    assert s["roots"] == [{"root_id": "0x8000.48:A9:8A:00:00:01", "device": "core"}]
    acc = next(b for b in s["bridges"] if b["device"] == "access 1")
    assert acc["root_device"] == "core" and acc["root_port"] == "ether1"
    assert s["blocked"] == [{"device_id": ACC, "device": "access 1", "port": "ether2", "bridge": "bridge",
                             "role": "alternate-port"}]
    texts = " | ".join(w["text"] for w in s["warnings"])
    assert "legacy br-lan: STP vypnuté, ale 2 linky" in texts and "ether5" not in texts
    assert "není spravované" not in texts


def test_unmanaged_root_and_multiple_roots():
    invs = _invs(core_root_mac="00:0C:42:99:99:99")
    invs[CORE]["stp_bridges"][0]["root-bridge"] = "false"
    invs[ACC]["stp_bridges"][0]["root-bridge-id"] = "0x7000.48:A9:8A:00:00:10"
    s = stp.site_stp(DEVS, invs)
    texts = " | ".join(w["text"] for w in s["warnings"])
    assert "STP root bridge 0x8000.00:0C:42:99:99:99 není spravované" in texts
    assert "2 různých STP root bridge" in texts


def test_port_info_has_stp_role():
    p = ports.port_info(_invs()[ACC])
    assert p["ether2"]["stp_role"] == "alternate-port" and p["ether2"]["stp_forwarding"] is False
    assert p["ether2"]["edge"] is False


def test_collect_bridge_monitor_names_by_order():
    from test_inventory_backup import FakeApi

    responses = {s.path: [] for s in inventory.SECTIONS}
    responses["/interface/bridge"] = [{"name": "bridge", "protocol-mode": "rstp"},
                                      {"name": "br-old", "protocol-mode": "none"},
                                      {"name": "br2", "protocol-mode": "mstp"}]
    responses[("POST", "/interface/bridge/monitor")] = lambda b: [{"root-bridge": "true"}, {"root-bridge": "false"}]
    api = FakeApi(responses)
    data, errors = inventory.collect(api)
    body = next(c[2] for c in api.calls if c[1] == "/interface/bridge/monitor")
    assert body["numbers"] == "bridge,br2" and errors == []
    assert [r["name"] for r in data["stp_bridges"]] == ["bridge", "br2"]
    api = FakeApi(responses, {"/interface/bridge/monitor": RosApiError(400, "no such command")})
    data, errors = inventory.collect(api)
    assert errors == [] and "stp_bridges" not in data


def test_consistency_of_protocol_region_and_cost_mode():
    b = lambda dev, proto="mstp", region="micharna", rev="0", cost="long": {"device": dev, "protocol": proto, "region": region, "revision": rev, "cost_mode": cost}
    assert stp.consistency([b("a"), b("b"), b("c")]) == []
    assert stp.consistency([b("a"), b("x", proto="none", region="", cost="")]) == []            # a bridge without STP does not count in the comparison
    got = {w["code"]: w["text"] for w in stp.consistency([b("a"), b("b"), b("c", region=""), b("d", cost="short"), b("e", cost="short")])}
    assert set(got) == {"mstp_region", "stp_cost_mode"}
    assert "micharna: a, b, d, e · nenastaveno: c" in got["mstp_region"]
    assert "long: a, b, c · short: d, e" in got["stp_cost_mode"]
    got = {w["code"] for w in stp.consistency([b("a"), b("b", rev="1"), b("c", proto="rstp", region="")])}
    assert got == {"stp_protocol", "mstp_revision"}                                               # an RSTP switch does not count into regions
    assert stp.consistency([b("a", cost=""), b("b", cost="short")]) == []                         # older RouterOS does not report the method – not compared
    # the site view carries the region and the counting method and the warning is visible in it
    invs = _invs()
    invs[CORE]["bridges"][0].update({"protocol-mode": "mstp", "region-name": "micharna"})
    invs[ACC]["bridges"][0].update({"protocol-mode": "mstp", "region-name": ""})
    invs[CORE]["bridge_cost"] = [{"name": invs[CORE]["bridges"][0]["name"], "port-cost-mode": "long"}]
    s = stp.site_stp(DEVS, invs)
    core = next(x for x in s["bridges"] if x["device"] == "core" and x["protocol"] == "mstp")
    assert (core["region"], core["cost_mode"]) == ("micharna", "long")
    assert any(w.get("code") == "mstp_region" for w in s["warnings"])


def test_topology_changes_are_counted_per_ten_minutes():
    t0 = 1_800_000_000.0
    inv = lambda n, last="5m": {"stp_bridges": [{"name": "bridge", "topology-changes": str(n), "last-topology-change": last}]}
    h = stp.health(None, inv(100), t0)                                     # the first read is only a baseline
    assert stp.tc_stats(h, "bridge", t0) == {"tc_total": 100, "tc_hour": 0, "tc_day": 0, "tc_last_s": 300}
    for i in range(1, 7):
        h = stp.health(h, inv(100 + 10 * i, "49s"), t0 + 300 * i)
    got = stp.tc_stats(h, "bridge", t0 + 1800 + 30)
    assert (got["tc_total"], got["tc_hour"], got["tc_day"], got["tc_last_s"]) == (160, 60, 60, 79)
    assert stp.tc_stats(h, "bridge", t0 + 1800 + 2 * 3600)["tc_hour"] == 0 and stp.tc_stats(h, "bridge", t0 + 1800 + 2 * 3600)["tc_day"] == 60
    h2 = stp.health(h, inv(3), t0 + 2100)                                  # restart: the counter started from zero
    assert stp.tc_stats(h2, "bridge", t0 + 2100)["tc_hour"] == 63
    h3 = stp.health(h, inv(900), t0 + 1800 + 7200)                         # a long gap: only a new baseline
    assert stp.tc_stats(h3, "bridge", t0 + 1800 + 7200)["tc_day"] == 60
    assert stp.health(h, {"stp_bridges": [{"name": "bridge"}]}, t0)["bridges"] == {}        # version without the counter
    assert stp.tc_stats(None, "bridge", t0)["tc_hour"] is None
    # ports: the increase between two full inventories, without a new read the last state stays
    pm = lambda a, b: dict(inv(160), stp_port_monitor=[{"interface": "sfp1", "topology-changes": str(a)},
                                                       {"interface": "ether2", "topology-changes": str(b)}])
    h = stp.health(h, pm(500, 7), t0 + 3600)
    assert stp.top_port(h) is None
    h = stp.health(h, pm(580, 9), t0 + 7200)
    assert stp.top_port(h) == {"port": "sfp1", "d": 80, "span": 3600}
    assert stp.top_port(stp.health(h, inv(161), t0 + 7500)) == {"port": "sfp1", "d": 80, "span": 3600}


def test_flapping_warning_once_per_site():
    row = lambda dev, n, port=None: {"device": dev, "bridge": "bridge", "tc_hour": n, "tc_port": port}
    assert stp.flapping([row("a", 0), row("b", 5), row("c", None)]) == []
    w = stp.flapping([row("a", 8), row("b", 110, {"port": "sfp1", "d": 80, "span": 3600}), row("c", 0)])
    assert len(w) == 1 and (w[0]["code"], w[0]["severity"]) == ("stp_flapping", "critical")
    assert "b bridge 110×, nejvíc portem sfp1; a bridge 8×" in w[0]["text"]
    assert stp.flapping([row("a", 8)])[0]["severity"] == "warning"
    t0 = 1_800_000_000.0
    invs = _invs()
    name = invs[CORE]["bridges"][0]["name"]
    invs[CORE]["stp_health"] = {"bridges": {name: {"n": 50, "at": t0, "last_s": 20, "b": {str(int(t0 // 600)): 30}}}}
    s = stp.site_stp(DEVS, invs, now=t0 + 60)
    core = next(x for x in s["bridges"] if x["device"] == "core" and x["bridge"] == name)
    assert (core["tc_hour"], core["tc_last_s"]) == (30, 80) and any(w.get("code") == "stp_flapping" for w in s["warnings"])


def test_collect_port_monitor_only_on_full_inventory():
    from test_inventory_backup import FakeApi

    responses = {s.path: [] for s in inventory.SECTIONS}
    responses["/interface/bridge"] = [{"name": "bridge", "protocol-mode": "rstp"}]
    responses["/interface/bridge/port"] = [{".id": "*1", "interface": "ether1", "bridge": "bridge"},
                                           {".id": "*2", "interface": "ether2", "bridge": "bridge", "inactive": "true"},
                                           {".id": "*3", "interface": "sfp1", "bridge": "bridge"}]
    responses[("POST", "/interface/bridge/monitor")] = lambda b: [{"root-bridge": "true", "topology-changes": "7"}]
    responses[("POST", "/interface/bridge/port/monitor")] = lambda b: [{"topology-changes": "1", "role": "designated-port"},
                                                                       {"topology-changes": "5"}]
    api = FakeApi(responses)
    data, errors = inventory.collect(api)
    body = next(c[2] for c in api.calls if c[1] == "/interface/bridge/port/monitor")
    assert body["numbers"] == "*1,*3" and errors == []
    assert data["stp_port_monitor"] == [{"interface": "ether1", "topology-changes": "1"}, {"interface": "sfp1", "topology-changes": "5"}]
    api = FakeApi(responses)
    data, errors = inventory.collect(api, full=False)
    assert "stp_port_monitor" not in data and not [c for c in api.calls if c[1] == "/interface/bridge/port/monitor"]
    api = FakeApi(responses, {"/interface/bridge/port/monitor": RosApiError(500, "boom")})
    data, errors = inventory.collect(api)
    assert errors == [] and "stp_port_monitor" not in data
