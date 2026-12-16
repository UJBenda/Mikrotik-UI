"""Firewall – overview and check: findings and the "would it pass?" test over the MikroTik default configuration."""

import copy

import pytest

from mtcontroller import fwcheck
from test_firewall import DEFCONF

BASE = dict(DEFCONF,
            addresses=[{"address": "192.168.88.1/24", "interface": "bridge"}, {"address": "81.2.3.4/30", "interface": "ether1"}],
            routes_default=[{"dst-address": "0.0.0.0/0", "gateway": "81.2.3.5", "immediate-gw": "81.2.3.5%ether1"}],
            resource={"uptime": "2w3d4h"})


def _inv(**kw):
    inv = copy.deepcopy(BASE)
    inv.update(kw)
    return inv


def _codes(c):
    return [f["code"] for f in c["findings"]]


def test_defconf_is_clean_and_exposed_port_listed():
    c = fwcheck.check(_inv())
    # default configuration: only rules without hits (counters zero except one), nothing critical
    assert [f["level"] for f in c["findings"] if f["level"] != "info"] == []
    assert c["exposed"] == [{"nat": 1, "protocol": "tcp", "ports": "8443", "target": "192.168.88.10:443", "open": True, "comment": None}]
    assert c["summary"]["rules"] == 11 and c["summary"]["nat"] == 2 and c["summary"]["exposed"] == 1
    assert c["summary"]["dropped_packets"] == 1234 and c["uptime_days"] == 17.2
    assert fwcheck.check({"interfaces": []}) is None


def test_risky_port_forward_and_restricted_one():
    nat = BASE["fw_nat"] + [
        {"chain": "dstnat", "action": "dst-nat", "in-interface-list": "WAN", "protocol": "tcp", "dst-port": "3389", "to-addresses": "192.168.88.31"},
        {"chain": "dstnat", "action": "dst-nat", "in-interface": "ether1", "protocol": "tcp", "dst-port": "2222", "to-addresses": "192.168.88.5", "to-ports": "22"},
        {"chain": "dstnat", "action": "dst-nat", "in-interface-list": "WAN", "protocol": "tcp", "dst-port": "5900", "to-addresses": "192.168.88.6", "src-address-list": "servis"},
        {"chain": "dstnat", "action": "dst-nat", "in-interface-list": "WAN", "to-addresses": "192.168.88.7"},
        {"chain": "dstnat", "action": "dst-nat", "in-interface-list": "WAN", "protocol": "tcp", "dst-port": "23", "to-addresses": "192.168.88.8", "disabled": "true"},
        {"chain": "dstnat", "action": "dst-nat", "in-interface-list": "LAN", "protocol": "tcp", "dst-port": "22", "to-addresses": "192.168.88.9"}]
    c = fwcheck.check(_inv(fw_nat=nat))
    crit = [f for f in c["findings"] if f["level"] == "critical"]
    assert [(f["code"], f["nat"]) for f in crit] == [("exposed", [2]), ("exposed", [3]), ("exposed_all", [5])]
    assert crit[0]["title"] == "Vzdálená plocha (RDP): otevřeno celému internetu" and "192.168.88.31" in crit[0]["text"]
    assert crit[1]["title"].startswith("SSH")                      # the internal port after a forward is risky too
    assert [p["nat"] for p in c["exposed"]] == [1, 2, 3, 4, 5] and c["exposed"][3]["open"] is False


def test_open_from_internet_missing_basics_and_shadowed():
    # without a rule that drops from WAN: everything passes from the internet inside and to the router
    rules = [r for r in BASE["fw_filter"] if r.get("action") != "drop"]
    c = fwcheck.check(_inv(fw_filter=rules))
    assert {"wan_forward", "wan_input", "no_invalid"} <= set(_codes(c))
    assert c["findings"][0]["level"] == "critical"
    # a rule after "drop everything from WAN" is never used; a rule for another zone is
    rules = BASE["fw_filter"] + [
        {"chain": "forward", "action": "drop", "in-interface-list": "WAN"},
        {"chain": "forward", "action": "accept", "in-interface-list": "WAN", "protocol": "tcp", "dst-port": "8080", "packets": "0"},
        {"chain": "forward", "action": "accept", "in-interface-list": "LAN", "protocol": "tcp", "dst-port": "25", "packets": "5"},
        {"chain": "forward", "action": "accept", "in-interface-list": "LAN", "protocol": "tcp", "dst-port": "26", "packets": "0"}]
    c = fwcheck.check(_inv(fw_filter=rules))
    sh = next(f for f in c["findings"] if f["code"] == "shadowed")
    assert sh["rules"] == [12] and "dřív): 12 (11)." in sh["text"]
    # a shadowed rule is not repeated among unused ones; without a week of runtime unused ones are not reported at all
    assert next(f for f in c["findings"] if f["code"] == "unused")["rules"] == [14]
    assert "unused" not in _codes(fwcheck.check(_inv(fw_filter=rules, resource={"uptime": "3d"})))
    assert "unused" not in _codes(fwcheck.check(_inv(fw_filter=rules, resource={})))


def test_manual_rules_only_on_managed_gateway():
    rules = [dict(r, comment="mtc: zaklad") for r in BASE["fw_filter"]] + [{"chain": "forward", "action": "accept", "protocol": "tcp", "dst-port": "8080", "comment": "stary server"}]
    assert "manual" not in _codes(fwcheck.check(_inv(fw_filter=rules)))
    m = next(f for f in fwcheck.check(_inv(fw_filter=rules), managed=True)["findings"] if f["code"] == "manual")
    assert m["rules"] == [11] and m["level"] == "info"
    # a gateway without a single controller rule: all are manual, the finding would say nothing
    assert "manual" not in _codes(fwcheck.check(_inv(), managed=True))


def test_trace_follows_router_logic():
    inv = _inv()
    # from LAN to the internet: no rule decides → default allow
    t = fwcheck.trace(inv, "192.168.88.50", "8.8.8.8", "udp", 53)
    assert (t["verdict"], t["default"], t["chain"], t["src_zone"], t["dst_zone"]) == ("allow", True, "forward", "LAN", "WAN")
    assert t["in_interface"] == "bridge" and t["out_interface"] == "ether1"
    # ipsec rules have a condition that cannot be evaluated → "maybe", not a decision
    assert [m["rule"] for m in t["maybe"]] == [5, 6] and t["maybe"][0]["why"] == ["ipsec-policy"]
    # from the internet into the LAN: rule 10 drops it
    t = fwcheck.trace(inv, "1.2.3.4", "192.168.88.10", "tcp", 443)
    assert (t["verdict"], t["rule"], t["src_zone"]) == ("block", 10, "WAN") and "z WAN" in t["rule_summary"]
    # from the internet to the public address and a forwarded port: NAT rewrites the destination and rule 10 (!dstnat) no longer applies
    t = fwcheck.trace(inv, "1.2.3.4", "81.2.3.4", "tcp", 8443)
    assert t["verdict"] == "allow" and t["dstnat"] and t["query"]["dst"] == "192.168.88.10" and t["query"]["port"] == 443
    assert "Přesměrování (NAT 1)" in t["steps"][0] and t["chain"] == "forward"
    # from the internet to the router outside forwards: input is dropped by rule 4 (everything not from LAN)
    t = fwcheck.trace(inv, "1.2.3.4", "81.2.3.4", "tcp", 8291)
    assert (t["verdict"], t["rule"], t["chain"]) == ("block", 4, "input")
    # ping to the router from the internet: allowed by rule 2 (icmp)
    t = fwcheck.trace(inv, "1.2.3.4", "81.2.3.4", "icmp", None)
    assert (t["verdict"], t["rule"]) == ("allow", 2)
    # from LAN to the router: nothing drops it
    assert fwcheck.trace(inv, "192.168.88.50", "192.168.88.1", "tcp", 8291)["verdict"] == "allow"


def test_trace_ports_lists_jumps_and_bad_input():
    rules = [
        {"chain": "forward", "action": "accept", "connection-state": "established,related"},
        {"chain": "forward", "action": "jump", "jump-target": "hoste", "in-interface-list": "LAN"},
        {"chain": "hoste", "action": "accept", "protocol": "tcp", "dst-port": "80,443,8000-8100"},
        {"chain": "hoste", "action": "drop", "dst-address-list": "zakazane"},
        {"chain": "hoste", "action": "return"},
        {"chain": "hoste", "action": "drop"},
        {"chain": "forward", "action": "drop", "disabled": "true"},
        {"chain": "forward", "action": "reject", "protocol": "udp"}]
    inv = _inv(fw_filter=rules, fw_addrlists=[{"list": "zakazane", "address": "9.9.9.0/24"}])
    tr = lambda dst, proto, port: fwcheck.trace(inv, "192.168.88.50", dst, proto, port)  # noqa: E731
    assert (tr("8.8.8.8", "tcp", 8050)["verdict"], tr("8.8.8.8", "tcp", 8050)["rule"]) == ("allow", 2)      # port range in the jump
    assert (tr("9.9.9.9", "tcp", 25)["verdict"], tr("9.9.9.9", "tcp", 25)["rule"]) == ("block", 3)          # seznam adres
    assert tr("8.8.8.8", "tcp", 25)["default"]                                                               # return → back → nothing
    assert (tr("8.8.8.8", "udp", 53)["verdict"], tr("8.8.8.8", "udp", 53)["rule"]) == ("block", 7)          # disabled 6 is skipped
    # an unknown address list = don't know, not "does not match"
    inv2 = _inv(fw_filter=rules[:4])
    del inv2["fw_filter"][0]
    assert fwcheck.trace(inv2, "192.168.88.50", "9.9.9.9", "tcp", 25)["maybe"][0]["why"] == ["dst-address-list"]
    for bad in (("x", "8.8.8.8", "tcp", 1), ("1.1.1.1", "", "tcp", 1), ("1.1.1.1", "8.8.8.8", "sctp", 1),
                ("1.1.1.1", "8.8.8.8", "tcp", 0), ("1.1.1.1", "8.8.8.8", "tcp", "abc"), ("1.1.1.1", "8.8.8.8", "udp", 70000)):
        with pytest.raises(fwcheck.TraceError):
            fwcheck.trace(inv, *bad)
    with pytest.raises(fwcheck.TraceError):
        fwcheck.trace({}, "1.1.1.1", "8.8.8.8", "tcp", 1)


def test_api_check_and_trace():
    from helpers import drop_db
    from mtcontroller.db import operator_scope
    from test_flow import _login
    from test_modules import _adopted, _env

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.2", "gw")
        c = _login(app)
        U = f"/api/admin/tenants/{tid}/devices/{gw}/fwcheck"
        # without a firewall in the inventory: an empty check, the test refuses understandably
        assert c.get(U).json() == {"findings": [], "exposed": [], "summary": None, "uptime_days": None}
        assert c.post(U, json_body={"src": "1.2.3.4", "dst": "8.8.8.8", "protocol": "tcp", "port": 80}).status_code == 400
        with operator_scope(db) as tx:
            for sec in fwcheck.SECTIONS:
                if sec in BASE:
                    tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                                  ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
                               {"t": str(tid), "d": str(gw), "s": sec, "v": BASE[sec]})
        r = c.get(U).json()
        assert r["summary"]["rules"] == 11 and r["exposed"][0]["target"] == "192.168.88.10:443"
        t = c.post(U, json_body={"src": "1.2.3.4", "dst": "192.168.88.10", "protocol": "tcp", "port": 443})
        assert t.status_code == 200 and t.json()["verdict"] == "block" and t.json()["rule"] == 10
        bad = c.post(U, json_body={"src": "x", "dst": "192.168.88.10", "protocol": "tcp", "port": 443})
        assert bad.status_code == 400 and "odkud" in bad.json()["detail"]
        assert c.get(f"/api/admin/tenants/{tid}/devices/00000000-0000-4000-8000-000000000000/fwcheck").status_code == 404
        # the test changes nothing: no command for the device nor an extra audit record
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action LIKE 'fw%%'")["n"] == 0
    finally:
        drop_db(name)
