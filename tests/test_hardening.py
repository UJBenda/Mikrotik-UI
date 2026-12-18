"""Configuration security audit: findings, collection without secrets, alert, counts in the list."""

from helpers import drop_db
from test_flow import _login
from test_inventory_backup import FakeApi
from test_modules import _adopted, _env

from mtcontroller import alerts, hardening, inventory
from mtcontroller.db import operator_scope

DEFCONF = {  # default home configuration of RouterOS v7 (simplified)
    "addresses": [{"address": "192.168.88.1/24", "interface": "bridge"},
                  {"address": "81.2.3.4/24", "interface": "ether1", "dynamic": "true"}],
    "fw_filter": [{"chain": "input", "action": "accept", "connection-state": "established,related,untracked"},
                  {"chain": "input", "action": "drop", "connection-state": "invalid"},
                  {"chain": "input", "action": "accept", "protocol": "icmp"},
                  {"chain": "input", "action": "drop", "in-interface-list": "!LAN"}],
    "ip_services": [{"name": n, "disabled": "false", "address": ""} for n in ("telnet", "ftp", "www", "ssh", "winbox", "api")]
                   + [{"name": "www-ssl", "disabled": "false", "address": "10.200.0.1/32"}],
    "users": [{"name": "admin", "group": "full", "disabled": "false"}, {"name": "mtc-ctl", "group": "mtc"}],
    "mac_server": {"allowed-interface-list": "LAN"}, "mac_winbox": {"allowed-interface-list": "LAN"},
    "neighbor_discovery": {"discover-interface-list": "LAN"}, "dns": {"allow-remote-requests": "true"},
    "snmp": {"enabled": "false"}, "socks": {"enabled": "false"}, "proxy": {"enabled": "false"},
    "bw_server": {"enabled": "true"}, "romon": {"enabled": "false"},
}


def _codes(inv):
    return {f["code"]: f["severity"] for f in hardening.audit(inv)}


def test_defconf_has_no_critical():
    c = _codes(DEFCONF)
    assert not any(v == "critical" for v in c.values())
    assert c["service_telnet"] == "warning" and c["service_www"] == "warning" and c["service_api"] == "warning"
    assert c["default_admin"] == "info" and c["bw_server"] == "info"
    assert "service_www-ssl_open" not in c  # limited to management
    assert c["service_ssh_open"] == "info"  # public IP, ssh from anywhere


def test_exposed_router_is_critical():
    inv = dict(DEFCONF, fw_filter=[{"chain": "input", "action": "drop", "protocol": "tcp", "dst-port": "23"},
                                   {"chain": "input", "action": "drop", "connection-state": "invalid"},
                                   {"chain": "forward", "action": "drop"},
                                   {"chain": "input", "action": "drop", "disabled": "true"}],
               mac_server={"allowed-interface-list": "all"}, snmp={"enabled": "true"},
               snmp_communities=[{"is_public": True, "open": True, "disabled": "false"}],
               socks={"enabled": "true"})
    c = _codes(inv)
    assert c["no_input_firewall"] == "critical" and c["open_resolver"] == "critical"
    assert c["mac_server_all"] == "warning" and c["snmp_public"] == "warning" and c["socks_enabled"] == "warning"
    assert hardening.audit(inv)[0]["severity"] == "critical"  # critical first
    # without a public IP (behind NAT) it is not critical
    priv = dict(inv, addresses=[{"address": "192.168.88.1/24", "interface": "bridge"},
                                {"address": "100.64.1.2/10", "interface": "ether1"}])
    assert "no_input_firewall" not in _codes(priv)


def test_collect_snmp_community_never_stored():
    responses = {s.path: [] for s in inventory.SECTIONS}
    responses["/snmp/community"] = [{"name": "public", "addresses": "0.0.0.0/0"},
                                    {"name": "TajnaKomunita42", "addresses": "10.0.0.5/32"}]
    data, errors = inventory.collect(FakeApi(responses))
    assert data["snmp_communities"] == [{"is_public": True, "disabled": None, "open": True},
                                        {"is_public": False, "disabled": None, "open": False}]
    assert "TajnaKomunita42" not in str(data)


def test_alert_and_device_list_count():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        inv = dict(DEFCONF, fw_filter=[])
        inventory.store(db, tid, gw, inv, [])
        with operator_scope(db) as tx:
            found = {(a.kind, a.subject) for a in alerts.conditions(tx)}
        assert ("security_exposed", "no_input_firewall") in found and ("security_exposed", "open_resolver") in found
        c = _login(app)
        d = c.get(f"/api/admin/tenants/{tid}/devices").json()[0]
        assert d["security_issues"] == 2 + 4  # 2 critical + telnet, ftp, www, api
        det = c.get(f"/api/admin/tenants/{tid}/devices/{gw}").json()
        assert det["security"][0]["code"] == "no_input_firewall" and det["security"][0]["fix"]
        inventory.store(db, tid, gw, DEFCONF, [])
        with operator_scope(db) as tx:
            assert not any(a.kind == "security_exposed" for a in alerts.conditions(tx))
    finally:
        drop_db(name)


def test_fix_scripts():
    f = hardening.audit(DEFCONF)
    apply, revert, labels = hardening.fix_scripts(["service_telnet", "bw_server", "default_admin", "service_telnet"], f)
    assert apply == "/ip service set telnet disabled=yes\n/tool bandwidth-server set enabled=no\n"
    assert revert == "/tool bandwidth-server set enabled=yes\n/ip service set telnet disabled=no\n"
    assert labels == ["vypnout Telnet", "vypnout bandwidth-test server"]
    # only findings the device really has; nothing fixable = error
    import pytest

    with pytest.raises(ValueError):
        hardening.fix_scripts(["socks_enabled", "default_admin"], f)
    marked = {x["code"]: x["fixable"] for x in hardening.fixable(f)}
    assert marked["service_telnet"] is True and marked["default_admin"] is False
    # never disable the controller's path (www-ssl, ssh, winbox)
    assert not any(c in hardening.FIXES for c in ("service_www-ssl", "service_ssh", "service_winbox"))


def test_security_overview_and_fix_plan():
    import re

    from helpers import make_managed
    from test_flow import _device_post

    from mtcontroller.db import operator_scope
    from mtcontroller.plans import MONITORED

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        inventory.store(db, tid, gw, dict(DEFCONF), [])
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        sec = c.get(base + "/security").json()
        assert len(sec) == 1 and sec[0]["id"] == gw and sec[0]["plan_open"] is False
        fx = {f["code"] for f in sec[0]["findings"] if f["fixable"]}
        assert {"service_telnet", "service_ftp", "bw_server"} <= fx
        assert c.post(base + f"/devices/{gw}/hardening-fix", json_body={"codes": ["default_admin"]}).status_code == 400
        # a monitored device: no plan, only the commands to paste into WinBox
        assert sec[0]["managed"] is False
        r = c.post(base + f"/devices/{gw}/hardening-fix", json_body={"codes": ["service_telnet", "service_ftp"]})
        assert r.status_code == 400 and r.json()["detail"] == MONITORED
        r = c.post(base + f"/devices/{gw}/hardening-fix", json_body={"codes": ["service_telnet"], "preview": True})
        assert r.status_code == 200 and "/ip service set telnet disabled=yes" in r.json()["script"]
        with operator_scope(db) as tx:
            assert not tx.fetchone("SELECT 1 FROM config_plan")
        make_managed(db, gw)
        r = c.post(base + f"/devices/{gw}/hardening-fix", json_body={"codes": ["service_telnet", "service_ftp"]})
        assert r.status_code == 201, r.text
        pid = r.json()["plan_id"]
        assert c.get(base + "/security").json()[0]["plan_open"] is True
        # delivery with automatic revert
        assert c.post(base + f"/plans/{pid}/approve", json_body={}).status_code == 200
        s = _device_post(app, "/api/checkin", "key-GW1", {"sstp": "up"}).text
        assert "/ip service set telnet disabled=yes" in s and "mtc-revert" in s
        assert re.search(r"ack\\\?id=\d+", s)
    finally:
        drop_db(name)


def test_device_mode():
    """device-mode: an empty value = the mode's default state; home forbids fetch and scheduler; flagged = critical."""
    assert hardening.device_mode({}) is None
    adv = hardening.device_mode({"device_mode": {"mode": "advanced", "fetch": "", "flagged": "false"}})
    assert adv == {"mode": "advanced", "flagged": False,
                   "features": {"fetch": True, "scheduler": True, "bandwidth-test": True, "sniffer": True}}
    home = {"device_mode": {"mode": "home"}}
    f = {x["code"]: x for x in hardening.audit(home)}
    assert f["device_mode_mgmt"]["severity"] == "warning" and "fetch, scheduler" in f["device_mode_mgmt"]["text"]
    assert "fetch=yes scheduler=yes" in f["device_mode_mgmt"]["fix"]
    # home with fetch and scheduler allowed (as the adoption safeguard advises) is fine; basic has no bandwidth-test
    ok = {"device_mode": {"mode": "home", "fetch": "true", "scheduler": "yes"}}
    assert "device_mode_mgmt" not in {x["code"] for x in hardening.audit(ok)}
    assert hardening.device_mode({"device_mode": {"mode": "basic"}})["features"]["bandwidth-test"] is False
    bad = {x["code"]: x for x in hardening.audit({"device_mode": {"mode": "advanced", "flagged": "true"}})}
    assert bad["device_mode_flagged"]["severity"] == "critical" and "flagged=no" in bad["device_mode_flagged"]["fix"]
