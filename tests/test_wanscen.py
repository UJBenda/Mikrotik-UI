"""Multiple uplinks by scenario: configuration check and generated scripts (nothing verified on a real gateway)."""
from __future__ import annotations

import copy
import re

import pytest

from mtcontroller import wanscen
from test_wanconf import two


def _cfg(**over):
    c = {"scenario": "A", "links": [{"iface": "ether1", "name": "Optika", "role": "main"},
                                    {"iface": "ether2", "name": "LTE", "role": "backup"}]}
    c.update(over)
    return c


def _ok_script(s: str) -> None:
    s.encode("ascii")
    assert s.count("{") == s.count("}") and s.count("[") == s.count("]")
    assert s.count('"') % 2 == 0 or '\\"' in s


def test_detect_links_and_local():
    d = wanscen.detect(two())
    assert [l["iface"] for l in d["links"]] == ["ether1", "ether2"]
    assert d["local"] == ["192.168.88.0/24"] and d["blockers"] == []


def test_failover_a_script():
    inv = two()
    cfg = wanscen.normalize(_cfg(), wanscen.detect(inv))
    assert cfg["links"][0]["targets"] == ["1.0.0.1", "8.8.4.4"]
    g = wanscen.generate(cfg, inv)
    a, r = g["apply"], g["revert"]
    _ok_script(a)
    _ok_script(r)
    assert 'gateway="81.2.3.5%ether1" distance=1 routing-table=main comment="mtc-wan wan1 dflt"' in a
    assert 'gateway="10.7.0.1%ether2" distance=2 routing-table=main comment="mtc-wan wan2 dflt"' in a
    assert "/ip dhcp-client set [find where interface=\"ether1\"] add-default-route=no script=" in a
    assert "dst-address=1.0.0.1/32 blackhole distance=250" in a
    assert '/tool netwatch add host=8.8.4.4 type=icmp interval=10s thr-loss-percent=60 comment="mtc-wan wan1"' in a
    assert '/system scheduler add name="mtc-wan" interval=10s' in a
    assert "mangle add" not in a and "routing rule add" not in a      # A without marks and rules
    assert "mtc-wan-off " in a and "action=masquerade" not in a     # masquerade on the WAN list already exists
    # revert: clients back, manual routes enabled, cleanup
    assert 'add-default-route=yes script=""' in r and "/system scheduler remove" in r and "mtc-wan-off " in r
    # evaluation script: hysteresis and connection cleanup
    assert "mtcWanOk" in a and "connection remove" in a
    assert g["original"]["dhcp"] == {"ether1": "yes", "ether2": "yes"}
    assert all(not re.search(r"[^\x20-\x7e\n]", x) for x in (a, r))


def test_masquerade_added_when_missing():
    inv = two()
    inv["fw_nat"] = []
    g = wanscen.generate(wanscen.normalize(_cfg(), wanscen.detect(inv)), inv)
    assert g["apply"].count("action=masquerade") == 2


def test_loadbalance_b_and_server():
    inv = two()
    c = _cfg(scenario="B", links=[{"iface": "ether1", "role": "lb", "weight": 2}, {"iface": "ether2", "role": "lb"}],
             servers=[{"name": "mail", "ip": "192.168.88.10", "iface": "ether1", "out_ports": "25", "on_down": "wait"}])
    cfg = wanscen.normalize(c, wanscen.detect(inv))
    a = wanscen.generate(cfg, inv)["apply"]
    _ok_script(a)
    assert a.count("per-connection-classifier=src-address:3/") == 3
    assert 'new-connection-mark="mtc-wan1s"' in a and 'routing-table="mtc-wan1s"' in a
    assert 'in-interface="ether2" connection-state=new' in a
    assert "fasttrack-connection" in a and "connection-mark=!no-mark" in a
    assert 'new-routing-mark="mtc-wan2"' in a


def test_c_networks():
    inv = two()
    inv["addresses"].append({"address": "192.168.20.1/24", "interface": "vlan20", "network": "192.168.20.0"})
    c = _cfg(scenario="C", nets=[{"net": "192.168.20.0/24", "iface": "ether2", "fallback": False}])
    a = wanscen.generate(wanscen.normalize(c, wanscen.detect(inv)), inv)["apply"]
    assert 'src-address=192.168.20.0/24 action=lookup-only-in-table table="mtc-wan2s"' in a
    assert 'dst-address=192.168.88.0/24 action=lookup-only-in-table table=main' in a


@pytest.mark.parametrize("cfg,msg", [
    (_cfg(scenario="X"), "scénář"),
    (_cfg(links=[{"iface": "ether9"}, {"iface": "ether2"}]), "na bráně není"),
    (_cfg(links=[{"iface": "ether1"}]), "2–3 linky"),
    (_cfg(links=[{"iface": "ether1", "targets": ["8.8.8.8"]}, {"iface": "ether2", "targets": ["8.8.8.8"]}]), "dvou linek"),
    (_cfg(links=[{"iface": "ether1", "targets": ["10.0.0.1"]}, {"iface": "ether2"}]), "veřejná"),
    (_cfg(servers=[{"ip": "8.8.8.8", "iface": "ether1"}]), "vnitřní"),
    (_cfg(scenario="B", links=[{"iface": "ether1", "role": "lb"}, {"iface": "ether2", "role": "main"}]), "rozložení"),
    (_cfg(links=[{"iface": "ether1", "name": 'a"b'}, {"iface": "ether2"}]), "název"),
])
def test_normalize_errors(cfg, msg):
    with pytest.raises(wanscen.ScenarioError, match=msg):
        wanscen.normalize(cfg, wanscen.detect(two()))


def test_blockers():
    inv = two(fw_mangle=[{"chain": "prerouting", "action": "mark-routing", "new-routing-mark": "isp2"}],
              routing_rules=[{"src-address": "192.168.88.0/25", "table": "isp2", "action": "lookup"}])
    b = wanscen.detect(inv)["blockers"]
    assert len(b) == 2
    with pytest.raises(wanscen.ScenarioError):
        wanscen.generate(wanscen.normalize(_cfg(), wanscen.detect(inv)), inv)
    assert "7.10" in wanscen.detect(two(), "7.10.2")["blockers"][0]
    assert wanscen.detect(two(), "7.16")["blockers"] == []
    inv = two()
    inv["dhcp_client"][0]["has_script"] = True
    assert "vlastní skript" in wanscen.detect(inv)["blockers"][0]


def test_detect_after_apply_keeps_down_link():
    """An uplink disabled by the scenario (no active route, client without its own route) stays among the uplinks."""
    inv = two()
    for c in inv["dhcp_client"]:
        c["add-default-route"] = "no"
    inv["routes_default"] = [{"dst-address": "0.0.0.0/0", "gateway": "81.2.3.5%ether1", "distance": "1", "active": "true",
                              "comment": "mtc-wan wan1 dflt", "routing-table": "main"}]
    assert {l["iface"] for l in wanscen.detect(inv)["links"]} == {"ether1", "ether2"}


def test_original_kept_on_redeploy():
    inv = two()
    cfg = wanscen.normalize(_cfg(), wanscen.detect(inv))
    orig = {"dhcp": {"ether1": "yes"}, "pppoe": {}, "dns": "1.2.3.4"}
    g = wanscen.generate(cfg, copy.deepcopy(inv), orig)
    assert g["original"] is orig and "interface=\"ether2\"] add-default-route" not in g["revert"]


def test_api_scenario_plan_and_approve():
    from helpers import drop_db, make_managed
    from mtcontroller.db import operator_scope
    from mtcontroller.plans import MONITORED
    from test_flow import _login
    from test_modules import _adopted, _env

    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        U = f"/api/admin/tenants/{tid}/sites/{sid}/wan/scenario"
        assert c.get(U).status_code == 400            # without a gateway
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.2", "gw")
        inv = two()
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway', ros_version = '7.16.2' WHERE id = %(d)s", {"d": str(gw)})
            for sec in wanscen.SECTIONS:
                if sec in inv:
                    tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                                  ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
                               {"t": str(tid), "d": str(gw), "s": sec, "v": inv[sec]})
        s = c.get(U).json()
        assert [l["iface"] for l in s["detect"]["links"]] == ["ether1", "ether2"] and not s["deployed"] and s["config"] is None
        r = c.post(U, json_body={"config": _cfg(), "preview": True})
        assert r.status_code == 200 and "mtc-wan wan1 dflt" in r.json()["script"] and "plan_id" not in r.json()
        assert c.post(U, json_body={"config": _cfg(scenario="Q")}).status_code == 400
        # a monitored gateway gets only the preview (the script to paste in WinBox), no plan and no stored scenario
        assert s["gateway"]["managed"] is False
        r = c.post(U, json_body={"config": _cfg()})
        assert r.status_code == 400 and r.json()["detail"] == MONITORED and c.get(U).json()["config"] is None
        make_managed(db, gw)
        r = c.post(U, json_body={"config": _cfg()})
        assert r.status_code == 201
        pid = r.json()["plan_id"]
        s = c.get(U).json()
        assert s["config"]["scenario"] == "A" and s["plan"]["id"] == pid
        assert c.post(f"/api/admin/tenants/{tid}/plans/{pid}/approve").status_code == 200
        with operator_scope(db) as tx:
            p = tx.fetchone("SELECT status, revert_script, module FROM config_plan WHERE id = %(i)s", {"i": pid})
            assert p["status"] == "queued" and "mtc-wan" in p["revert_script"]
            a = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'plan.create'")
            assert a["n"] >= 1
        # removal / test only when the scenario is on the gateway
        assert c.post(U, json_body={"action": "remove"}).status_code == 400
        assert c.post(U, json_body={"action": "test", "tag": "wan1"}).status_code == 400
        assert c.post(U, json_body={"action": "test", "tag": "x; rm"}).status_code == 400
        # scenario on the gateway: switchover test and removal (revert = deploy again)
        with operator_scope(db) as tx:
            tx.execute("UPDATE config_plan SET status = 'applied' WHERE id = %(i)s", {"i": pid})
            tx.execute("""UPDATE device_inventory SET data = %(v)s WHERE device_id = %(d)s AND section = 'routes_static'""",
                       {"d": str(gw), "v": [{"dst-address": "0.0.0.0/0", "gateway": "81.2.3.5%ether1", "routing-table": "main",
                                             "comment": "mtc-wan wan1 dflt", "disabled": "false"}]})
        s = c.get(U).json()
        assert s["deployed"] and s["links"][0]["tag"] == "wan1" and s["links"][0]["on"]
        r = c.post(U, json_body={"action": "test", "tag": "wan1"})
        assert r.status_code == 201
        r = c.post(U, json_body={"action": "remove"})
        assert r.status_code == 201 and "/system scheduler remove" in r.json()["script"]
        with operator_scope(db) as tx:
            p = tx.fetchone("SELECT revert_script FROM config_plan WHERE id = %(i)s", {"i": r.json()["plan_id"]})
            assert "/system scheduler add" in p["revert_script"]
    finally:
        drop_db(name)


def _inv_dg():
    inv = two()
    inv["addresses"] += [{"address": "192.168.30.1/24", "interface": "vlan30", "network": "192.168.30.0"},
                         {"address": "10.255.1.2/30", "interface": "wg-o2", "network": "10.255.1.0"},
                         {"address": "10.255.2.2/30", "interface": "wg-vf", "network": "10.255.2.0"}]
    inv["wg"] = [{"name": "wg-o2", "listen-port": "13231", "running": "true"}, {"name": "wg-vf", "listen-port": "13232"}]
    inv["routes_static"] = [{"dst-address": "10.10.0.0/16", "gateway": "wg-o2", "routing-table": "main", "comment": "ruční"}]
    return inv


def test_addons_d_to_g():
    inv = _inv_dg()
    d = wanscen.detect(inv)
    assert [t["iface"] for t in d["tunnels"]] == ["wg-o2", "wg-vf"] and d["blockers"] == []
    cfg = _cfg(saver={"iface": "ether2", "nets": ["192.168.88.0/24"], "limit": 20},
               inbound=[{"name": "mail", "iface": "ether2", "proto": "tcp", "ports": "25,443", "to_ip": "192.168.88.10"}],
               services=[{"name": "banka", "iface": "ether1", "dst": "kb.cz, 185.12.4.0/24", "fallback": False}],
               vpn={"tunnels": [{"iface": "wg-o2", "link": "ether1", "probe": "10.255.1.1"},
                                {"iface": "wg-vf", "link": "ether2", "probe": "10.255.2.1"}], "nets": ["10.10.0.0/16"]})
    c = wanscen.normalize(cfg, d)
    g = wanscen.generate(c, inv)
    a = g["apply"]
    _ok_script(a)
    # D
    assert 'out-interface="ether2" connection-state=new src-address-list=!mtc-wan-saver action=reject' in a
    assert 'max-limit=20M/20M' in a
    assert 'established,related out-interface="ether2"' in a
    # E
    assert 'chain=dstnat in-interface="ether2" protocol=tcp dst-port=25,443 action=dst-nat to-addresses=192.168.88.10' in a
    assert 'in-interface="ether2" connection-state=new connection-mark=no-mark' in a
    # F
    assert 'list="mtc-wan-f1" address=kb.cz' in a and 'new-connection-mark="mtc-wan1s"' in a
    # G
    assert 'dst-address=10.10.0.0/16 gateway="wg-o2" distance=1 comment="mtc-wan vpn1 dflt"' in a
    assert 'dst-address=10.10.0.0/16 gateway="wg-vf" distance=2 comment="mtc-wan vpn2 dflt"' in a
    assert 'src-port=13232 action=mark-routing new-routing-mark="mtc-wan2s"' in a
    assert 'host=10.255.2.1 type=icmp' in a and 'vpn2\\"=180' in a
    assert 'list="mtc-wan-lan" address=10.10.0.0/16' in a        # the headquarters is not split into the internet
    assert any("vlastní trasy do centrály" in w for w in g["warnings"])
    assert "/queue simple remove" in g["revert"]
    fields = [x["field"] for x in g["changes"]]
    assert {"úsporná záloha", "příchozí mail", "služba banka", "VPN do centrály"} <= set(fields)


def test_c_with_marks_rules_first():
    inv = _inv_dg()
    c = _cfg(scenario="C", nets=[{"net": "192.168.30.0/24", "iface": "ether2"}],
             services=[{"name": "m365", "iface": "ether1", "dst": "13.107.0.0/16"}])
    a = wanscen.generate(wanscen.normalize(c, wanscen.detect(inv)), inv)["apply"]
    i_mark = a.index('routing-mark="mtc-wan1" action=lookup-only-in-table')
    assert a.index("mtc-wan vnitrni") < i_mark < a.index('src-address=192.168.30.0/24 action=lookup')


@pytest.mark.parametrize("over,msg", [
    ({"saver": {"iface": "ether1", "nets": ["192.168.88.0/24"]}}, "záloha"),
    ({"saver": {"iface": "ether2", "nets": []}}, "aspoň jednu"),
    ({"inbound": [{"iface": "ether2", "ports": "", "to_ip": "192.168.88.10"}]}, "porty"),
    ({"inbound": [{"iface": "ether2", "ports": "25", "to_ip": "8.8.8.8"}]}, "vnitřní"),
    ({"services": [{"name": "x", "iface": "ether1", "dst": "rm -rf"}]}, "není adresa"),
    ({"services": [{"name": "x", "iface": "ether1", "dst": "10.0.0.0/8"}]}, "veřejná"),
    ({"vpn": {"tunnels": [{"iface": "wg-o2", "link": "ether1", "probe": "10.255.1.1"},
                          {"iface": "wg-vf", "link": "ether1", "probe": "10.255.2.1"}], "nets": ["10.10.0.0/16"]}}, "jinou linkou"),
    ({"vpn": {"tunnels": [{"iface": "wg-o2", "link": "ether1", "probe": "10.255.9.1"},
                          {"iface": "wg-vf", "link": "ether2", "probe": "10.255.2.1"}], "nets": ["10.10.0.0/16"]}}, "druhý konec"),
    ({"vpn": {"tunnels": [{"iface": "wg-o2", "link": "ether1", "probe": "10.255.1.1"},
                          {"iface": "wg-vf", "link": "ether2", "probe": "10.255.2.1"}], "nets": ["192.168.88.0/24"]}}, "vnitřní"),
])
def test_addon_errors(over, msg):
    with pytest.raises(wanscen.ScenarioError, match=msg):
        wanscen.normalize(_cfg(**over), wanscen.detect(_inv_dg()))
