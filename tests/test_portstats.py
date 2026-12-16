"""Port traffic (Traffic section): port roles, volume and peaks in the right direction, utilization,
edges without double counting, device filter, port detail."""

from datetime import datetime, timedelta, timezone

import pytest

from helpers import drop_db
from mtcontroller import portstats
from mtcontroller.db import tenant_scope
from mtcontroller.services import ServiceError
from test_flow import _login
from test_modules import _adopted, _env


def test_rate_and_role():
    assert portstats._rate_bps("1Gbps") == 1_000_000_000
    assert portstats._rate_bps("2.5Gbps") == 2_500_000_000
    assert portstats._rate_bps("100Mbps") == 100_000_000
    assert portstats._rate_bps(None) is None and portstats._rate_bps("auto") is None
    assert portstats.port_role("ether1", {}, None, {"ether1"}) == "wan"
    assert portstats.port_role("ether2", {"stp_role": "root-port"}, None, set()) == "uplink"
    assert portstats.port_role("ether3", {}, {"kind": "router", "managed": True, "source": "neighbor"}, set()) == "uplink"
    assert portstats.port_role("ether4", {"stp_role": "designated-port"}, {"kind": "switch", "source": "neighbor"}, set()) == "infra"
    assert portstats.port_role("ether5", {}, {"kind": "ap", "source": "neighbor"}, set()) == "ap"
    assert portstats.port_role("ether6", {}, {"kind": "pc", "source": "client"}, set()) == "client"
    assert portstats.port_role("ether7", {}, None, set()) == "none"


def test_window():
    a, b = portstats.window(None, None)
    assert timedelta(hours=23, minutes=59) < b - a <= timedelta(hours=24)
    with pytest.raises(ServiceError):
        portstats.window("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z")
    with pytest.raises(ServiceError):
        portstats.window("včera", None)
    future = datetime.now(timezone.utc) + timedelta(days=3)
    a, b = portstats.window(None, future.isoformat())
    assert b <= datetime.now(timezone.utc) + timedelta(seconds=1)


def _inv(tx, tid, did, sections):
    for k, v in sections.items():
        tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                      ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""", {"t": tid, "d": did, "s": k, "v": v})


def _samples(tx, tid, did, name, rx_bps, tx_bps, errs=0):
    """Six 5-min samples up to now with the given rate (bit/s) in both directions."""
    now = datetime.now(timezone.utc)
    for i in range(7):
        at = now - timedelta(minutes=5 * (6 - i))
        tx.execute("""INSERT INTO interface_sample (tenant_id, device_id, at, name, running, rx_bytes, tx_bytes,
                          rx_errors, tx_errors, rx_drops, tx_drops, link_downs)
                      VALUES (%(t)s, %(d)s, %(at)s, %(n)s, true, %(rx)s, %(tx)s, %(e)s, 0, 0, 0, 0)""",
                   {"t": tid, "d": did, "at": at, "n": name, "rx": i * rx_bps * 300 // 8, "tx": i * tx_bps * 300 // 8, "e": i * errs})


def test_site_ports_and_api():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        with tenant_scope(db, tid) as tx:
            tx.execute("UPDATE device SET role = 'gateway', managed_at = now() WHERE id = %(d)s", {"d": gw})
            tx.execute("UPDATE device SET role = 'switch' WHERE id = %(d)s", {"d": sw})
            ifs = lambda *n: [{"name": x, "type": "ether", "running": "true"} for x in n]
            mon = lambda *r: [{"name": x, "status": "link-ok", "rate": rate} for x, rate in r]
            _inv(tx, tid, gw, {"interfaces": ifs("ether1", "ether2"), "ethernet_monitor": mon(("ether1", "1Gbps"), ("ether2", "1Gbps")),
                               "dhcp_client": [{"interface": "ether1", "status": "bound"}],
                               "neighbors": [{"interface": "ether2", "identity": "sw", "mac-address": "AA:00:00:00:00:02"}]})
            _inv(tx, tid, sw, {"interfaces": ifs("ether1", "ether5", "ether6"),
                               "ethernet_monitor": mon(("ether1", "1Gbps"), ("ether5", "100Mbps"), ("ether6", "1Gbps")),
                               "neighbors": [{"interface": "ether1", "identity": "gw", "mac-address": "AA:00:00:00:00:01"}]})
            tx.execute("""INSERT INTO client (tenant_id, site_id, device_id, mac, ip, hostname, port, last_seen)
                          VALUES (%(t)s, %(s)s, %(d)s, 'AA:BB:CC:00:00:05', '192.168.10.5', 'tiskarna', 'ether5', now())""",
                       {"t": tid, "s": sid, "d": sw})
            # gateway WAN: 400 Mb/s in (download), 40 out; switch uplink the same; printer 80 Mb/s towards it = 80 % of 100M
            _samples(tx, tid, gw, "ether1", 400_000_000, 40_000_000)
            _samples(tx, tid, gw, "ether2", 40_000_000, 400_000_000)
            _samples(tx, tid, sw, "ether1", 400_000_000, 40_000_000)
            _samples(tx, tid, sw, "ether5", 2_000_000, 80_000_000, errs=3)

            r = portstats.site_ports(tx, sid)
        by = {(p["device"], p["port"]): p for p in r["ports"]}
        wan, up, pr = by[("gw", "ether1")], by[("sw", "ether1")], by[("sw", "ether5")]
        assert (wan["role"], up["role"], pr["role"], by[("sw", "ether6")]["role"]) == ("wan", "uplink", "client", "none")
        assert by[("gw", "ether2")]["role"] == "infra"
        # direction: on the WAN/uplink the download is rx, towards a client tx
        assert 390e6 < wan["down_peak"] < 410e6 and 39e6 < wan["up_peak"] < 41e6
        assert 79e6 < pr["down_peak"] < 81e6 and pr["util"] == 80 and pr["errors"] == 18
        assert pr["connected"]["name"] == "tiskarna"
        assert r["ports"][0]["port"] == "ether5"               # sorted by utilization
        assert abs(wan["down_bytes"] - 400_000_000 * 1800 / 8) < 1e6
        # edges: with the gateway in the selection only the WAN – the switch uplinks below it would count the traffic twice
        assert r["edges"] == [{"device_id": gw, "port": "ether1"}]
        assert r["totals"]["hot"] == 1 and r["totals"]["errors"] == 1
        assert r["series"] and all(350e6 < p["down"] < 450e6 for p in r["series"][1:-1] if p["down"])
        # switch only: its uplink is the edge
        with tenant_scope(db, tid) as tx:
            r2 = portstats.site_ports(tx, sid, only=[sw])
            d = portstats.port_detail(tx, sid, sw, "ether5")
        assert {p["device"] for p in r2["ports"]} == {"sw"} and r2["edges"] == [{"device_id": sw, "port": "ether1"}]
        assert [x["selected"] for x in r2["devices"]] == [True, False] or [x["selected"] for x in r2["devices"]] == [False, True]
        assert d["role"] == "client" and d["series"] and d["clients"][0]["hostname"] == "tiskarna" and d["flows"] is False
        # API
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/sites/{sid}"
        j = c.get(f"{base}/port-traffic?dev={sw}").json()
        assert {p["device"] for p in j["ports"]} == {"sw"}
        assert c.get(f"{base}/port-traffic?from=x").status_code == 400
        j = c.get(f"{base}/port-traffic/port?device={sw}&port=ether5").json()
        assert j["port"] == "ether5" and j["clients"][0]["ip"] == "192.168.10.5"
        assert c.get(f"{base}/port-traffic/port?device={gw}").status_code == 400
        assert c.get(f"{base}/traffic?dev={sw}").status_code == 200
        # busy port: printer 80 Mb/s on a 100M link for 30 min → above the default 80 % threshold for longer than 10 min
        with tenant_scope(db, tid) as tx:
            u = portstats.util_rows(tx, sid)
        assert [(x["port"], x["pct"]) for x in u] == [("ether5", 80)] and u[0]["minutes"] >= 25 and "sw: port ether5" in u[0]["text"]
        f = c.get(f"{base}/flow-findings").json()["findings"]
        assert any(x["kind"] == "port_util_high" and x["port"] == "ether5" for x in f)
        assert c.get(f"{base}/port-traffic").json()["util_rule"] == {"enabled": True, "pct": 80, "minutes": 10}
        # 90 % threshold or monitoring off → nothing
        assert c.put(f"{base}/flow-watch", json_body={"port_util_pct": 90}).status_code == 200
        with tenant_scope(db, tid) as tx:
            assert portstats.util_rows(tx, sid) == []
        assert c.put(f"{base}/flow-watch", json_body={"port_util": False}).status_code == 200
        assert c.put(f"{base}/flow-watch", json_body={"port_util_min": 1}).status_code == 400
        with tenant_scope(db, tid) as tx:
            assert portstats.util_rows(tx, sid) == []
    finally:
        drop_db(name)
