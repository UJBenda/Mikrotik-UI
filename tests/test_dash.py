"""Site overview: internet measurement from the gateway and the summary for the home screen."""
from test_wlink import FakeApi


def test_dash_and_wan_probe(monkeypatch):
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller import inventory, services, wanprobe
    from mtcontroller.db import operator_scope, tenant_scope

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw-hala")
        ap = _adopted(db, box, tid, sid, "AP1", "10.200.1.3", "ap-sklad")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/dash"
        r = c.get(url).json()                                         # no gateway and no data: nothing crashes
        assert r["gateway"] is None and r["probe"]["points"] == [] and r["probe"]["availability"] is None
        assert r["counts"]["clients"] == 0 and r["todo"] == [] and r["top_aps"] == []

        state = {"loss": 0}
        monkeypatch.setattr(services, "device_api", lambda tx, b, dev, timeout=10.0: FakeApi("-", -50, loss=state["loss"]))
        assert wanprobe.sample(db, box) == 0                          # no device has the gateway role
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": gw})
            tx.execute("UPDATE device SET role = 'ap' WHERE id = %(d)s", {"d": ap})
        inventory.store(db, tid, gw, {
            "resource": [{"uptime": "1w2d5h", "version": "7.16"}],
            "addresses": [{"address": "193.165.120.202/24", "interface": "ether1"}],
            "routes_default": [{"dst-address": "0.0.0.0/0", "gateway": "193.165.120.1", "immediate-gw": "193.165.120.1%ether1",
                                "active": "true", "distance": "1"}]}, [])
        assert wanprobe.sample(db, box) == 1 and wanprobe.sample(db, box) == 0   # next only after 5 minutes
        state["loss"] = 10
        with operator_scope(db) as tx:
            tx.execute("UPDATE wan_probe SET at = at - interval '10 minutes'")
        assert wanprobe.sample(db, box) == 1
        with operator_scope(db) as tx:
            hour = "date_trunc('hour', now())"
            tx.execute(f"""INSERT INTO interface_hourly (tenant_id, device_id, hour, name, rx_bps_avg, tx_bps_avg, samples)
                           VALUES (%(t)s, %(g)s, {hour}, 'ether1', 8000000, 800000, 12),
                                  (%(t)s, %(a)s, {hour}, 'wifi1', 1600000, 0, 12), (%(t)s, %(g)s, {hour}, 'ether5', 800000, 0, 12)""",
                       {"t": tid, "g": gw, "a": ap})
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, hostname, device_id, device, port, ssid, signal)
                          VALUES (%(t)s, %(s)s, '50:00:00:00:00:01', 'pc-vera', %(g)s, 'gw-hala', 'ether5', NULL, NULL),
                                 (%(t)s, %(s)s, '50:00:00:00:00:02', 'telefon', %(a)s, 'ap-sklad', 'wifi1', 'novak', '-61'),
                                 (%(t)s, %(s)s, '50:00:00:00:00:03', 'tablet', %(a)s, 'ap-sklad', 'wifi1', 'novak', '-71@HE')""",
                       {"t": tid, "s": sid, "g": gw, "a": ap})
            tx.execute("""INSERT INTO alert (tenant_id, device_id, kind, severity, message)
                          VALUES (%(t)s, %(a)s, 'offline', 'critical', 'zařízení se neozývá')""", {"t": tid, "a": ap})
            tx.execute("""INSERT INTO wifi_event (tenant_id, site_id, device_id, mac, kind)
                          VALUES (%(t)s, %(s)s, %(a)s, '50:00:00:00:00:02', 'connected'),
                                 (%(t)s, %(s)s, %(a)s, '50:00:00:00:00:02', 'connected'),
                                 (%(t)s, %(s)s, %(a)s, '50:00:00:00:00:09', 'auth_fail')""", {"t": tid, "s": sid, "a": ap})
        r = c.get(url + "?hours=24").json()
        g = r["gateway"]
        assert g["name"] == "gw-hala" and g["uptime"] == "1w2d5h" and g["wans"][0]["interface"] == "ether1"
        assert g["wans"][0]["address"] == "193.165.120.202" and g["wans"][0]["month_bytes"] == 8800000 * 450
        assert r["counts"]["gateway"] == 1 and r["counts"]["ap"] == 1 and r["counts"]["clients"] == 3
        pr = r["probe"]
        assert pr["samples"] == 2 and pr["availability"] == 50.0 and len(pr["points"]) >= 1
        assert {t["target"] for t in pr["targets"]} == {"1.1.1.1", "8.8.8.8"} and pr["targets"][0]["loss"] == 100.0
        assert r["top_aps"] == [{"device_id": ap, "name": "ap-sklad", "bytes": 1600000 * 450, "clients": 2}]
        assert r["top_switches"] == [{"device_id": gw, "name": "gw-hala", "bytes": 9600000 * 450 // 2, "ports": 2}]   # Wi-Fi does not count
        assert [(x["name"], x["port"], x["bytes"]) for x in r["top_clients"]] == [("pc-vera", "ether5", 800000 * 450)]
        assert r["signal"] == [{"device_id": ap, "name": "ap-sklad", "signal": -66, "clients": 2}]
        assert r["top_clients"][0]["device_id"] == gw and r["top_clients"][0]["mac"] == "50:00:00:00:00:01"
        # the end of a radio link without Wi-Fi clients is not an AP (even when its interface in the link is named differently)
        with operator_scope(db) as tx:
            tx.execute(f"""INSERT INTO interface_hourly (tenant_id, device_id, hour, name, rx_bps_avg, tx_bps_avg, samples)
                           VALUES (%(t)s, %(g)s, date_trunc('hour', now()), 'wlan60-1', 99000000, 0, 12)""", {"t": tid, "g": gw})
            tx.execute("""INSERT INTO wlink (tenant_id, site_id, kind, a_device, a_iface, a_mac, b_device, b_iface, b_mac)
                          VALUES (%(t)s, %(s)s, 'w60g', %(g)s, 'wlan60-station-1', '-', %(a)s, 'wlan60-9', '-')""",
                       {"t": tid, "s": sid, "g": gw, "a": ap})
        r2 = c.get(url + "?hours=24").json()
        assert [x["name"] for x in r2["top_aps"]] == ["ap-sklad"]            # an AP with clients stays even when it is the end of a link
        with operator_scope(db) as tx:
            tx.execute("DELETE FROM wlink")
            tx.execute("DELETE FROM interface_hourly WHERE name = 'wlan60-1'")
        assert r["wifi_auth"] == {"ok": 2, "fail": 1}
        assert r["todo_total"] == 1 and r["todo"][0]["device"] == "ap-sklad" and r["todo"][0]["kind"] == "offline"
        with tenant_scope(db, tid) as tx:
            assert wanprobe.series(tx, sid, 24 * 7)["samples"] == 2
    finally:
        drop_db(name)


from helpers import drop_db  # noqa: E402
from test_modules import _adopted, _env  # noqa: E402

from mtcontroller import dash, inventory  # noqa: E402
from mtcontroller.db import operator_scope, tenant_scope  # noqa: E402


def test_site_dash_health_signal_services():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "G1", "10.200.1.1", "gw")
        ap = _adopted(db, box, tid, sid, "A1", "10.200.1.2", "ap")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway', managed_at = now() WHERE id = %(d)s", {"d": gw})
            tx.execute("UPDATE device SET role = 'ap', state = 'offline' WHERE id = %(d)s", {"d": ap})
            for i, (ssid, sig) in enumerate([(None, None), ("Firma", "-45"), ("Firma", "-58@5Ghz"), ("Firma", "-80"), ("Firma", "-81")]):
                tx.execute("""INSERT INTO client (tenant_id, site_id, mac, device_id, device, ssid, signal, last_seen)
                              VALUES (%(t)s, %(s)s, %(m)s, %(d)s, 'ap', %(ssid)s, %(sig)s, now())""",
                           {"t": tid, "s": sid, "m": f"02:00:00:00:00:0{i}", "d": ap, "ssid": ssid, "sig": sig})
            for proto, port, b in [(6, 443, 900), (17, 443, 300), (6, 445, 100), (6, 22, 50), (17, 53, 40), (6, 25, 30), (0, 0, 7)]:
                tx.execute("""INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up, bytes_down, flows)
                              VALUES (%(t)s, %(s)s, %(d)s, date_trunc('hour', now()), '10.0.0.5', '1.1.1.1', %(p)s, %(o)s, %(b)s, 0, 1)""",
                           {"t": tid, "s": sid, "d": gw, "p": proto, "o": port, "b": b})
        inventory.store(db, tid, gw, {"resource": {"cpu-load": "12", "uptime": "9d"}}, [])
        with tenant_scope(db, tid) as tx:
            d = dash.site_dash(tx, sid, 24)
        c = d["counts"]
        assert (c["managed"], c["watched"], c["foreign"], c["wired"], c["wifi"]) == (1, 1, 0, 1, 4)
        assert d["roles"]["ap"]["total"] == 1 and d["roles"]["ap"]["offline"][0]["id"] == ap
        assert d["roles"]["gateway"]["offline"] == [] and d["gateway"]["cpu"] == 12
        assert [b["clients"] for b in d["signal_hist"]] == [1, 1, 0, 0, 2]
        svc = d["services"]
        assert [s["name"] for s in svc] == ["HTTPS", "QUIC", "SMB", "SSH", ""]
        assert svc[-1]["bytes"] == 40 + 30 + 7          # the rest + an "other" row from flows
    finally:
        drop_db(name)
