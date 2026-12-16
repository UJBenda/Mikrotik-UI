"""Findings from traffic: scanning, password guessing, group rule, unusual volume."""
from __future__ import annotations

from helpers import drop_db
from mtcontroller import alerts, flowwatch, groups
from mtcontroller.db import operator_scope, tenant_scope
from test_modules import _adopted, _env

H = "hodina"


def test_detect_scan_sweep_bruteforce():
    agg = {}
    for port in range(1000, 1150):                                   # 150 ports on two addresses, small attempts
        agg[("gw", H, "192.168.10.57", f"192.168.20.{port % 2 + 1}", 6, port)] = [60, 0, 1, 1]
    for i in range(1, 221):                                          # one port on 220 addresses
        agg[("gw", H, "192.168.10.58", f"10.9.{i // 200}.{i % 200 + 1}", 6, 445)] = [60, 0, 1, 1]
    agg[("gw", H, "192.168.10.5", "91.240.118.7", 6, 22)] = [9000, 9000, 300, 180]       # password guessing on SSH
    agg[("gw", H, "192.168.10.5", "8.8.8.8", 6, 22)] = [900, 900, 30, 12]                # a few connections are not an attack
    for i in range(1, 400):                                          # a DNS server with many destinations is not network sweeping
        agg[("gw", H, "192.168.10.2", f"9.9.{i // 250}.{i % 250}", 17, 53)] = [80, 120, 2, 1]
    for port in range(2000, 2200):                                   # torrent: many ports, but big data
        agg[("gw", H, "192.168.10.9", f"5.5.5.{port % 250}", 6, port)] = [500_000, 2_000_000, 900, 3]
    for port in range(49152, 49152 + 900):                           # a server with many clients on ephemeral ports is not a scan
        agg[("gw", H, "192.168.10.3", f"172.20.2.{port % 20 + 1}", 17, port)] = [90, 0, 1, 1]
    agg[("gw", H, "192.168.10.9", "0.0.0.0", 0, 0)] = [1, 1, 1, 1]
    got = {(f["kind"], f["client"]): f for f in flowwatch.detect(agg)}
    assert set(got) == {("scan", "192.168.10.57"), ("sweep", "192.168.10.58"), ("brute", "192.168.10.5")}
    assert got[("scan", "192.168.10.57")]["detail"] == {"ports": 150, "peers": 2}
    assert got[("sweep", "192.168.10.58")]["port"] == 445 and got[("sweep", "192.168.10.58")]["detail"]["peers"] == 220
    assert got[("brute", "192.168.10.5")]["peer"] == "91.240.118.7" and got[("brute", "192.168.10.5")]["detail"] == {"flows": 180, "service": "SSH"}
    assert flowwatch.detect({}) == []
    # thresholds and switches from the site settings
    strict = {"gw": flowwatch.settings({"scan_ports": 200, "brute": False})}
    assert {(f["kind"], f["client"]) for f in flowwatch.detect(agg, strict)} == {("sweep", "192.168.10.58")}
    assert flowwatch.detect(agg, {"gw": flowwatch.settings({"scan": False, "brute_flows": 500})}) == []
    assert flowwatch.settings({"scan_ports": 5, "brute": "ne", "cizí": 1, "volume_times": 4}) == dict(flowwatch.DEFAULTS, volume_times=4)
    assert flowwatch.clean({"scan_ports": 100, "brute": False, "volume_extra_mb": 500}) == {"brute": False, "volume_extra_mb": 500}
    import pytest
    from mtcontroller.services import ServiceError
    for bad in ({"scan_ports": 5}, {"brute": 1}, {"cizí": True}, {"volume_times": True}, []):
        with pytest.raises(ServiceError):
            flowwatch.clean(bad)


def test_findings_group_rule_volume_and_alerts():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, hostname, ip, device_id, device, port)
                          VALUES (%(t)s, %(s)s, 'AC:CC:8E:11:22:55', 'kamera-dvur', '192.168.30.17', %(g)s, 'gw', 'ether9'),
                                 (%(t)s, %(s)s, 'AC:CC:8E:11:22:56', 'nas', '192.168.10.8', %(g)s, 'gw', 'ether3')""",
                       {"t": tid, "s": sid, "g": gw})
            ins = lambda ago, client, peer, port, up: tx.execute(
                """INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up, bytes_down, flows)
                   VALUES (%(t)s, %(s)s, %(d)s, date_trunc('hour', now()) - make_interval(hours => %(a)s::int), %(c)s::inet,
                           %(p)s::inet, 6, %(port)s, %(u)s, 0, 1)""",
                {"t": tid, "s": sid, "d": gw, "a": ago, "c": client, "p": peer, "port": port, "u": up})
            ins(0, "192.168.30.17", "47.91.72.14", 443, 5_000_000)        # kamera ven
            ins(0, "192.168.30.17", "192.168.30.2", 554, 9_000_000)       # to an NVR in the network: fine
            ins(0, "192.168.30.17", "195.113.144.201", 123, 9_000_000)    # time does not count
            ins(1, "192.168.10.8", "5.9.1.1", 443, 6_000_000_000)         # NAS: dnes 6 GB…
            for day in (2, 3, 4, 5):
                ins(24 * day, "192.168.10.8", "5.9.1.1", 443, 500_000_000)    # …obvykle 0,5 GB
            flowwatch.store(tx, tid, sid, [{"device": gw, "kind": "scan", "client": "192.168.10.57", "peer": "0.0.0.0", "port": 0,
                                            "detail": {"ports": 412, "peers": 38}}])
            assert [f["kind"] for f in flowwatch.site_findings(tx, sid)] == ["flow_scan", "flow_volume"]   # group without a rule yet
        g = groups.create(db, tid, "Kamery", members=[{"kind": "client", "ref": "AC:CC:8E:11:22:55"}])
        assert g["rule"] == "none" and groups.update(db, tid, g["id"], {"rule": "no_internet"})["rule"] == "no_internet"
        with tenant_scope(db, tid) as tx:
            got = {f["kind"]: f for f in flowwatch.site_findings(tx, sid)}
        assert set(got) == {"flow_scan", "flow_group", "flow_volume"}
        assert got["flow_scan"]["text"] == "192.168.10.57 zkouší 412 různých portů na 38 adresách – vypadá to na skenování portů"
        assert got["flow_group"]["text"].startswith("kamera-dvur (192.168.30.17) ze skupiny Kamery mluví do internetu (5 MB") and "47.91.72.14" in got["flow_group"]["text"]
        assert got["flow_volume"]["text"] == "nas (192.168.10.8) odeslal za 24 hodin 6,0 GB, obvykle 500 MB za den"
        # site settings: a stricter volume threshold clears the finding, the switch too; the write goes to the audit
        from test_flow import _login
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/flow-watch"
        assert c.get(url).json()["settings"] == flowwatch.DEFAULTS
        assert c.put(url, json_body={"volume_times": 20}).json()["settings"]["volume_times"] == 20
        with tenant_scope(db, tid) as tx:
            assert "flow_volume" not in [f["kind"] for f in flowwatch.site_findings(tx, sid)]
        assert c.put(url, json_body={"scan_ports": 1}).status_code == 400
        assert c.put(url, json_body={}).json()["settings"] == flowwatch.DEFAULTS
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'site.flow_watch'")["n"] == 2
        flowwatch._volume = (0.0, [])
        with operator_scope(db) as tx:
            al = flowwatch.alerts(tx)
        assert sorted((a["kind"], a["severity"]) for a in al) == [("flow_group", "warning"), ("flow_scan", "critical"), ("flow_volume", "warning")]
        assert all(str(a["device_id"]) == gw for a in al)
        alerts.reconcile(db)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM alert WHERE kind LIKE %(k)s AND resolved_at IS NULL", {"k": "flow_%"})["n"] == 3
            tx.execute("UPDATE flow_finding SET last_at = now() - interval '2 hours'")     # scanning stopped
        with tenant_scope(db, tid) as tx:
            assert "flow_scan" not in [f["kind"] for f in flowwatch.site_findings(tx, sid)]
    finally:
        flowwatch._volume = (0.0, [])
        drop_db(name)
