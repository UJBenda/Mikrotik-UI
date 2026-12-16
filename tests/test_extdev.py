"""Foreign devices (Ubiquiti airOS): state conversion, composing links and detections, the client against a mocked airOS
over real HTTPS with a pinned certificate, storage, worker polls, alerts and API."""

import json
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest
from helpers import drop_db
from test_flow import _login
from test_modules import _adopted, _env
from test_rosapi import _self_signed

from mtcontroller import alerts, extdev
from mtcontroller.db import operator_scope, tenant_scope
from mtcontroller.services import ServiceError

AP_MAC, STA_MAC = "68:D7:9A:BE:0D:09", "68:D7:9A:BE:0A:E1"


def status(mode="ap", name="MICH-AP-MLYN", fw="v8.7.22", sta=True, essid="MLtoKR", freq=5180, freeram=21495808,
           own=AP_MAC, peer=STA_MAC, peer_name="Kravin-CL", peer_fw="WA.ar934x.v8.7.22.48486.260227.1959",
           signal=-67, remote_signal=-75, peer_free=29171712):
    """State in the shape of airOS 8.7 /status.cgi (trimmed of fields we do not read) – values from a real link."""
    link = {"mac": peer, "lastip": "192.168.93.51", "signal": signal, "noisefloor": -88, "distance": 150, "uptime": 160,
            "dl_signal_expect": -66, "ul_signal_expect": -55, "dl_capacity_expect": 520000, "ul_capacity_expect": 624000,
            "dl_linkscore": 69, "ul_linkscore": 61,
            "airmax": {"dl_capacity": 363285, "ul_capacity": 386100},
            "remote": {"hostname": peer_name, "platform": "NanoStation 5AC loco", "version": peer_fw,
                       "mode": "sta-ptp" if mode == "ap" else "ap-ptp", "signal": remote_signal, "noisefloor": -87,
                       "cpuload": 2.9702, "totalram": 63447040, "freeram": peer_free, "uptime": 1096, "power_time": 60187870,
                       "tx_power": 17, "antenna_gain": 13, "ipaddr": ["192.168.93.51"],
                       "ethlist": [{"ifname": "eth0", "enabled": True, "plugged": True, "duplex": True, "speed": 1000,
                                    "snr": [28, 28, 29, 30], "cable_len": 26}]}}
    eth_mac = own[:6] + "BF" + own[8:]
    return {"host": {"hostname": name, "uptime": 236, "power_time": 10572, "fwversion": fw, "devmodel": "NanoStation 5AC loco",
                     "totalram": 63447040, "freeram": freeram, "cpuload": 7.920792},
            "wireless": {"essid": essid, "mode": f"{mode}-ptp", "apmac": AP_MAC if mode == "ap" else peer, "antenna_gain": 13,
                         "frequency": freq, "distance": 150, "noisef": -88, "txpower": 10, "chanbw": 80,
                         "polling": {"use": 4}, "count": 1 if sta else 0, "sta": [link] if sta else []},
            "interfaces": [
                {"ifname": "eth0", "hwaddr": eth_mac, "status": {"plugged": True, "speed": 1000, "duplex": True, "cable_len": 68,
                                                                  "rx_errors": 0, "tx_errors": 0, "ipaddr": "0.0.0.0"}},
                {"ifname": "ath0", "hwaddr": own, "status": {"plugged": False, "ipaddr": "0.0.0.0"}},
                {"ifname": "br_93", "hwaddr": own, "status": {"plugged": True, "ipaddr": "192.168.93.50"}}]}


def _row(i, st, state="ok", fails=0, address="192.168.93.50", lost=None):
    d = extdev.normalize(st)
    return {"id": i, "kind": "airos", "address": address, "name": d["name"], "state": state, "error": None if state == "ok" else "x",
            "fails": fails, "data": d, "link_lost_min": lost}


def _lan(db, tid, device_id, nets=("192.168.93.2/24", "10.200.1.2/32")):
    """Site devices report an internal network (the tunnel /32 does not count) – only there may a foreign device be."""
    with tenant_scope(db, tid) as tx:
        tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, 'addresses', %(v)s)
                      ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
                   {"t": tid, "d": str(device_id), "v": [{"address": n, "interface": "bridge"} for n in nets]})


def test_site_address_limits():
    """Network scan via "Add foreign device": only addresses from the site's internal networks, not tunnels, the controller or the internet."""
    import ipaddress as ip
    nets = [ip.ip_network("192.168.93.0/24"), ip.ip_network("10.10.0.0/16")]
    blocked = [ip.ip_network("10.200.0.0/16"), ip.ip_network("10.10.0.1/32")]
    extdev.check_site_address("192.168.93.50", nets, blocked)
    for host, why in (("8.8.8.8", "veřejná"), ("10.200.4.7", "tunelů"), ("10.10.0.1", "controlleru"), ("192.168.94.1", "neleží"),
                      ("172.16.0.5", "neleží")):
        with pytest.raises(ServiceError) as e:
            extdev.check_site_address(host, nets, blocked)
        assert why in str(e.value), (host, e.value)
    with pytest.raises(ServiceError) as e:
        extdev.check_site_address("192.168.93.50", [], blocked)
    assert "nemá známé sítě" in str(e.value)


def test_address_only_customer_network_ips():
    assert extdev.parse_address(" 192.168.93.52 ") == ("192.168.93.52", 443)
    assert extdev.parse_address("192.168.93.52:8443") == ("192.168.93.52", 8443)
    assert extdev.parse_address("[fd00::5]:444") == ("fd00::5", 444)
    assert extdev.format_address("fd00::5", 444) == "[fd00::5]:444"
    for bad in ("", "kravin.local", "127.0.0.1", "169.254.3.3", "0.0.0.0", "224.0.0.1", "10.0.0.1:0", "10.0.0.1:70000", "::1"):
        with pytest.raises(ServiceError):
            extdev.parse_address(bad)


def test_normalize_turns_expectations_by_role():
    ap = extdev.normalize(status("ap"))
    assert (ap["name"], ap["model"], ap["fw"], ap["mode"], ap["ptp"]) == ("MICH-AP-MLYN", "NanoStation 5AC loco", "8.7.22", "ap", True)
    assert (ap["essid"], ap["freq"], ap["chanbw"], ap["ip"], ap["mac"]) == ("MLtoKR", 5180, 80, "192.168.93.50", AP_MAC)
    assert AP_MAC in ap["macs"] and len(ap["macs"]) == 2
    ln = ap["links"][0]
    # the AP hears the station: the expectation is "ul" (station → AP); the station hears the AP: "dl"
    assert (ln["signal"], ln["signal_expect"], ln["remote_signal"], ln["remote_expect"]) == (-67, -55, -75, -66)
    assert (ln["cap_dl"], ln["cap_ul"], ln["cap_dl_expect"], ln["peer_fw"], ln["peer_mode"]) == (363285, 386100, 520000, "8.7.22", "sta")
    assert ln["peer"]["eth"] == {"speed": 1000, "duplex": True, "plugged": True, "cable_len": 26, "rx_errors": None, "tx_errors": None}
    sta = extdev.normalize(status("sta", name="Kravin-CL", own=STA_MAC, peer=AP_MAC, peer_name="MICH-AP-MLYN", signal=-76, remote_signal=-68))
    ln = sta["links"][0]
    assert (ln["signal"], ln["signal_expect"], ln["remote_signal"], ln["remote_expect"]) == (-76, -66, -68, -55)
    # a broken or foreign shape must not crash
    assert extdev.normalize({"host": {}, "wireless": {"sta": ["x", None]}, "interfaces": "?"})["links"] == []


def test_build_merges_both_ends_and_finds_problems():
    ap = _row("a", status("ap"))
    sta = _row("b", status("sta", name="Kravin-CL", own=STA_MAC, peer=AP_MAC, peer_name="MICH-AP-MLYN", signal=-76,
                           remote_signal=-68, freeram=7118848), address="192.168.93.51")
    other = _row("c", status("ap", name="Kravin-AP", essid="KRtoCL", own="B4:FB:E4:68:AF:C5", peer="68:D7:9A:BE:0C:E0",
                             peer_name="Statek-CL", peer_fw="WA.ar934x.v8.7.25.48568.260730.1010", signal=-54, remote_signal=-65),
                 address="192.168.93.52")
    b = extdev.build([sta, ap, other])
    assert [x["essid"] for x in b["links"]] == ["MLtoKR", "KRtoCL"]
    ml = b["links"][0]
    assert ml["key"] == "68D79ABE0D09-68D79ABE0AE1" and ml["source"] == "a"        # the AP's view is taken
    assert (ml["ap"]["ext_id"], ml["sta"]["ext_id"]) == ("a", "b")
    assert (ml["ap"]["signal"], ml["ap"]["gap"], ml["sta"]["signal"], ml["sta"]["gap"]) == (-67, 12, -75, 9)
    codes = {(f["code"], f["subject"]) for f in b["findings"]}
    assert ("signal", "MICH-AP-MLYN ↔ Kravin-CL") in codes
    assert ("channel", "MLtoKR / KRtoCL") in codes
    assert ("firmware", "Kravin-AP ↔ Statek-CL") in codes
    assert not any(c == "signal" and "Kravin-AP" in s for c, s in codes)             # a link within the norm is not reported
    assert {f["code"] for f in ml["findings"]} == {"signal", "channel"}
    msg = next(f["message"] for f in b["findings"] if f["code"] == "signal")
    assert "o 12 dB horší" in msg and "MICH-AP-MLYN -67 dBm (čeká se -55)" in msg
    # low memory is reported by the end that has it (here the station seen from the AP – 29 MB, so nothing)
    assert not any(f["code"] == "memory" for f in b["findings"])
    low = extdev.build([_row("a", status("ap", peer_free=7118848))])
    assert [f["subject"] for f in low["findings"] if f["code"] == "memory"] == ["Kravin-CL"]
    # another channel = no overlap
    apart = extdev.build([ap, _row("c", status("ap", name="Kravin-AP", essid="KRtoCL", own="B4:FB:E4:68:AF:C5",
                                               peer="68:D7:9A:BE:0C:E0", peer_name="Statek-CL", freq=5500))])
    assert not any(f["code"] == "channel" for f in apart["findings"])


def test_build_down_and_lost_link():
    one_fail = extdev.build([_row("a", status("ap"), state="error", fails=1)])
    assert len(one_fail["links"]) == 1 and not any(f["code"] == "down" for f in one_fail["findings"])
    down = extdev.build([_row("a", status("ap"), state="error", fails=3)])
    assert down["links"] == [] and [f["code"] for f in down["findings"]] == ["down"]
    fresh = extdev.build([_row("a", status("ap", sta=False), lost=1)])
    assert fresh["findings"] == []                                                    # a restart of the peer is not reported right away
    lost = extdev.build([_row("a", status("ap", sta=False), lost=3)])
    assert [(f["code"], f["severity"]) for f in lost["findings"]] == [("link_down", "critical")]


class FakeAirOS:
    def __init__(self):
        self.password = "tajne-heslo"
        self.logins = 0
        self.token = "t1"
        self.status = status("ap")
        self.bodies: list[str] = []
        # the bridge MAC address table as returned by airOS 8.7 (brmacs.cgi) – the same address can be elsewhere in each bridge
        self.brmacs = {"brmacs": [{"bridge": "br0", "port": "eth0", "hwaddr": "dc:2c:6e:12:3a:1a", "ageing": "21.1"},
                                  {"bridge": "br1", "port": "eth0.93", "hwaddr": "dc:2c:6e:12:3a:1a", "ageing": "0.5"},
                                  {"bridge": "br0", "port": "eth0", "hwaddr": "94:40:c9:4d:e1:91", "ageing": "0.7"},
                                  {"bridge": "br1", "port": "ath0.93", "hwaddr": "94:40:c9:4d:e1:91", "ageing": "0.1"},
                                  {"bridge": "br1", "port": "ath0.93", "hwaddr": "38:32:7a:a0:6f:2d", "ageing": "0.4"}, None]}


def _server(state: FakeAirOS, certfile: Path, keyfile: Path):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, raw=b"", headers=()):
            self.send_response(code)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            state.bodies.append(body)
            if self.path != "/api/auth":
                return self._send(404)
            f = parse_qs(body)
            if f.get("username") != ["dohled"] or f.get("password") != [state.password]:
                return self._send(403, b"{}")
            state.logins += 1
            self._send(200, b"{}", [("Set-Cookie", f"AIROS_ABC={state.token}; Path=/; Secure; HttpOnly"), ("X-CSRF-ID", "csrf-1")])

        def do_GET(self):
            if self.path not in ("/status.cgi", "/brmacs.cgi?brmacs=y"):
                return self._send(404)
            if self.headers.get("Cookie") != f"AIROS_ABC={state.token}" or self.headers.get("X-CSRF-ID") != "csrf-1":
                return self._send(403, b"")
            body = state.status if self.path == "/status.cgi" else state.brmacs
            self._send(200, json.dumps(body).encode(), [("Content-Type", "application/json")])

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_airos_client_pins_certificate_and_reuses_session():
    tmp = Path(tempfile.mkdtemp())
    cert, key, fp = _self_signed(tmp)
    state = FakeAirOS()
    srv = _server(state, cert, key)
    port = srv.server_address[1]
    try:
        assert extdev.fetch_fingerprint("127.0.0.1", port) == fp
        assert state.bodies == []                                           # reading the fingerprint sends nothing
        st = extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp, cache_key="k1")
        assert st["host"]["hostname"] == "MICH-AP-MLYN" and state.logins == 1
        # with one login the bridge MAC address table comes too: address → [times on the cable, times on the air]
        assert extdev.normalize(st)["fdb"] == {"DC:2C:6E:12:3A:1A": [2, 0], "94:40:C9:4D:E1:91": [1, 1], "38:32:7A:A0:6F:2D": [0, 1]}
        state.brmacs = "nesmysl"                                            # a device without a table: the state still applies
        assert extdev.normalize(extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp))["fdb"] == {}
        assert state.logins == 2
        extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp, cache_key="k1")
        assert state.logins == 2                                            # the second poll runs on the stored session
        state.token = "t2"                                                  # the session expired → one new login
        extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp, cache_key="k1")
        assert state.logins == 3
        with pytest.raises(extdev.AuthFailed):
            extdev.airos_status("127.0.0.1", port, "dohled", "spatne", fp)
        # a certificate other than the pinned one: the connection ends before the password is sent
        sent = len(state.bodies)
        with pytest.raises(extdev.ExtError, match="jiný certifikát"):
            extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", "00" * 32)
        assert len(state.bodies) == sent
        with pytest.raises(extdev.ExtError, match="neodpovídá"):
            extdev.fetch_fingerprint("127.0.0.1", 1, timeout=1)
    finally:
        srv.shutdown()
        extdev._sessions.clear()


def _fake_device(monkeypatch, states: dict):
    """Instead of a network: address → state; the fingerprint is the same for all."""
    monkeypatch.setattr(extdev, "fetch_fingerprint", lambda host, port, timeout=8: "ab" * 32)

    def st(host, port, user, password, fingerprint, **kw):
        if password != "tajne-heslo":
            raise extdev.AuthFailed("zařízení odmítlo jméno nebo heslo")
        if host not in states:
            raise extdev.ExtError("zařízení neodpovídá (TimeoutError)")
        return states[host]

    monkeypatch.setattr(extdev, "airos_status", st)


def test_store_poll_alerts_and_api(monkeypatch):
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-mlyn")
        _lan(db, tid, sw)
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, device_id, device, port)
                          VALUES (%(t)s, %(s)s, %(m)s, %(d)s, 'sw-mlyn', 'ether5')""", {"t": tid, "s": sid, "m": AP_MAC, "d": sw})
        states = {"192.168.93.50": status("ap")}
        _fake_device(monkeypatch, states)
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/sites/{sid}/ext"
        body = {"kind": "airos", "address": "192.168.93.50", "username": "dohled", "password": "tajne-heslo"}

        # 1) test: first only the fingerprint to confirm, with the fingerprint a login and a summary
        r = c.post(base + "/probe", json_body=body)
        assert r.status_code == 200 and r.json()["need_pin"] is True, r.text
        assert r.json()["fingerprint_pretty"].startswith("AB:AB:")
        fp = r.json()["fingerprint"]
        r = c.post(base + "/probe", json_body={**body, "fingerprint": fp})
        assert r.json()["summary"] == {"name": "MICH-AP-MLYN", "model": "NanoStation 5AC loco", "fw": "8.7.22", "mode": "ap",
                                       "essid": "MLtoKR", "peers": [{"name": "Kravin-CL", "ip": "192.168.93.51"}]}
        assert c.post(base + "/probe", json_body={**body, "password": "spatne", "fingerprint": fp}).status_code == 400
        assert c.post(base + "/probe", json_body={**body, "address": "127.0.0.1"}).status_code == 400
        for bad in ("8.8.8.8", "10.200.1.9", "192.168.94.1"):     # internet, tunnel, foreign network
            r = c.post(base + "/probe", json_body={**body, "address": bad})
            assert r.status_code == 400 and "192.168.93" not in bad, (bad, r.text)

        # 2) adding: not without a confirmed fingerprint; the password only wrapped; audit without the password
        assert c.post(base, json_body=body).status_code == 400
        r = c.post(base, json_body={**body, "fingerprint": fp})
        assert r.status_code == 200, r.text
        eid = r.json()["id"]
        assert c.post(base, json_body={**body, "fingerprint": fp}).status_code == 400          # the same address a second time
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT username, wrapped_key, ciphertext, cert_fp, state FROM ext_device WHERE id = %(i)s", {"i": eid})
            assert row["cert_fp"] == fp and row["state"] == "ok"
            assert b"tajne-heslo" not in bytes(row["ciphertext"]) and b"tajne-heslo" not in bytes(row["wrapped_key"])
            au = tx.fetchall("SELECT action, after::text AS after FROM audit_log WHERE action LIKE 'extdev.%%'")
            assert [a["action"] for a in au] == ["extdev.add"] and "tajne" not in au[0]["after"]

        # 3) list: the added device + the peer "via" it; the place on the MikroTik port by MAC
        v = c.get(base).json()
        devs = {d["name"]: d for d in v["devices"]}
        assert set(devs) == {"MICH-AP-MLYN", "Kravin-CL"}
        me, peer = devs["MICH-AP-MLYN"], devs["Kravin-CL"]
        assert me["id"] == eid and me["where"] == {"device_id": sw, "device": "sw-mlyn", "port": "ether5"}
        assert (me["signal"], me["expect"], me["gap"], me["cap"], me["cap_expect"]) == (-67, -55, 12, 363285, 520000)
        assert peer["id"] is None and peer["via"] == "MICH-AP-MLYN" and (peer["signal"], peer["gap"]) == (-75, 9)
        assert peer["cap"] == 386100 and "password" not in json.dumps(v) and "wrapped" not in json.dumps(v)
        assert [f["code"] for f in v["findings"]] == ["signal"]
        key = v["links"][0]["key"]
        assert me["link"] == peer["link"] == key and v["links"][0]["ap"]["where"]["port"] == "ether5"

        # 3b) map and topology: the link hangs on the MikroTik port where the radio MAC is seen (here without devices behind the link → leaf)
        from mtcontroller import infra
        with tenant_scope(db, tid) as tx:
            tx.execute("UPDATE client SET last_seen = now() WHERE mac = %(m)s", {"m": AP_MAC})
            mv, tv = infra.site_view(tx, sid), infra.topology_view(tx, sid)
        xn = next(n for n in mv["nodes"] if n.get("xt"))
        assert (xn["id"], xn["kind"], xn["parent"], xn["parent_port"], xn["label"]) == (f"xt-link-{key}", "hub", sw, "ether5", "MLtoKR")
        assert xn["xt"] == {"type": "link", "label": "MLtoKR", "sub": "MICH-AP-MLYN ↔ Kravin-CL", "bad": True, "key": key, "signal": -75,
                            "cap": 363285, "distance": 150}
        assert not any(c["mac"] == AP_MAC for n in mv["nodes"] for c in n.get("clients") or [])      # the radio is no longer a "client"
        tn = next(n for n in tv["nodes"] if n.get("xt"))
        assert tn["label"] == "MLtoKR" and {"a": sw, "b": tn["id"], "ports": {sw: "ether5"}} in tv["edges"]

        # 4) worker polls: state, a sample only one per five minutes, an outage only after the third failure
        assert extdev.poll(db, box, force=True) == 1
        assert extdev.poll(db, box, force=True) == 1
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM ext_sample")["n"] == 1
            tx.execute("UPDATE ext_sample SET at = at - interval '10 minutes'")
        assert extdev.poll(db, box) == 0                                                   # not its turn yet
        states["192.168.93.50"] = status("ap", signal=-70, remote_signal=-77)
        assert extdev.poll(db, box, force=True) == 1
        d = c.get(f"{base}/links/{key}?hours=24").json()
        assert d["essid"] == "MLtoKR" and len(d["points"]) == 2 and d["points"][-1]["signal_ap"] == -70.0
        assert d["points"][-1]["signal_sta"] == -77.0 and d["others"][0]["bad"] is True
        assert c.get(f"{base}/links/XX").status_code == 404
        opened, _ = alerts.reconcile(db)
        got = {(a["kind"], a["subject"], str(a["device_id"])) for a in opened}
        assert got == {("ext_signal", "MICH-AP-MLYN ↔ Kravin-CL", sw)}

        del states["192.168.93.50"]
        for n in (1, 2):
            assert extdev.poll(db, box, force=True) == 0
            v = c.get(base).json()
            assert v["devices"][0]["state"] == "error" and len(v["links"]) == 1 and not any(f["code"] == "down" for f in v["findings"])
        extdev.poll(db, box, force=True)
        v = c.get(base).json()
        assert v["links"] == [] and [f["code"] for f in v["findings"]] == ["down"] and "TimeoutError" in v["devices"][0]["error"]
        opened, closed = alerts.reconcile(db)
        assert {a["kind"] for a in opened} == {"ext_down"} and len(closed) == 1

        # 5) a link without a peer: reported only after two minutes
        states["192.168.93.50"] = status("ap", sta=False)
        extdev.poll(db, box, force=True)
        assert c.get(base).json()["findings"] == []
        with operator_scope(db) as tx:
            tx.execute("UPDATE ext_device SET link_lost = now() - interval '5 minutes'")
            assert tx.fetchone("SELECT count(*) AS n FROM ext_sample WHERE NOT up")["n"] == 1
        assert [f["code"] for f in c.get(base).json()["findings"]] == ["link_down"]
        states["192.168.93.50"] = status("ap")
        extdev.poll(db, box, force=True)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT link_lost FROM ext_device")["link_lost"] is None

        # 6) access change: first the fingerprint to confirm, then storing; a wrong password changes nothing
        r = c.put(f"/api/admin/tenants/{tid}/ext/{eid}", json_body={})
        assert r.json() == {"need_pin": True, "fingerprint": fp, "fingerprint_pretty": extdev.pretty_fp(fp), "changed": False}
        assert c.put(f"/api/admin/tenants/{tid}/ext/{eid}", json_body={"fingerprint": fp, "password": "spatne"}).status_code == 400
        assert c.put(f"/api/admin/tenants/{tid}/ext/{eid}", json_body={"fingerprint": fp}).json()["ok"] is True

        # 7) another customer does not see the device; removal deletes the samples too and writes an audit
        with tenant_scope(db, "00000000-0000-0000-0000-000000000001") as tx:
            assert tx.fetchall("SELECT id FROM ext_device") == [] and tx.fetchall("SELECT ext_id FROM ext_sample") == []
        assert c.delete(f"/api/admin/tenants/{tid}/ext/{eid}").status_code == 200
        assert c.delete(f"/api/admin/tenants/{tid}/ext/{eid}").status_code == 404
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM ext_sample")["n"] == 0
            acts = [a["action"] for a in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'extdev.%%' ORDER BY id")]
            assert acts == ["extdev.add", "extdev.update", "extdev.remove"]
        assert c.get(base).json() == {"devices": [], "links": [], "findings": []}
    finally:
        extdev._sessions.clear()
        drop_db(name)


# --- SNMP and templates -------------------------------------------------------------------------------------------

from test_snmp import Agent  # noqa: E402

from mtcontroller import snmp, snmptpl  # noqa: E402

UBNT = {"vendor": "Test", "model": "airMAX", "match_oid": "1.3.6.1.4.1.10002", "ports": True, "items": [
    {"label": "Frekvence", "oid": "1.3.6.1.4.1.41112.1.4.1.1.4.1", "unit": "MHz", "scale": 1, "min": None, "max": None},
    {"label": "Volná paměť", "oid": ".1.3.6.1.4.1.10002.1.1.1.1.2.0", "unit": "MB", "scale": "0,001", "min": 20, "max": ""},
    {"label": "GPS", "oid": "1.3.6.1.4.1.41112.1.4.9.5.0", "unit": "", "scale": None, "min": None, "max": None},
    {"label": "Chybí", "oid": "1.3.6.1.4.1.41112.9.9.9", "unit": "", "scale": 1, "min": None, "max": None}]}


def test_template_validation():
    c = snmptpl.clean(UBNT)
    assert c["items"][1] == {"label": "Volná paměť", "oid": "1.3.6.1.4.1.10002.1.1.1.1.2.0", "unit": "MB", "scale": 0.001, "min": 20.0, "max": None}
    assert c["items"][2]["scale"] == 1 and c["match_oid"] == "1.3.6.1.4.1.10002"
    for bad, why in (({**UBNT, "vendor": ""}, "výrobce"), ({**UBNT, "match_oid": "abc"}, "sysObjectID"),
                     ({**UBNT, "items": [{"label": "x", "oid": "nic"}]}, "OID"), ({**UBNT, "items": [{"label": "", "oid": "1.3.6"}]}, "popis"),
                     ({**UBNT, "items": [{"label": "x", "oid": "1.3.6", "scale": 0}]}, "nula"),
                     ({**UBNT, "items": [{"label": "x", "oid": "1.3.6", "min": 5, "max": 1}]}, "mez"),
                     ({**UBNT, "items": [{"label": "x", "oid": "1.3.6"}, {"label": "y", "oid": "1.3.6"}]}, "už v šabloně"),
                     ({**UBNT, "items": [{"label": "x", "oid": "1.3.6", "scale": "abc"}]}, "číslo"),
                     ({**UBNT, "ports": False, "items": []}, "nic nečetla"), ({**UBNT, "items": [{"label": "x", "oid": "1.3.6"}] * 41}, "nejvýš")):
        with pytest.raises(ServiceError, match=why):
            snmptpl.clean(bad)
    ts = [{"id": "a", "match_oid": "1.3.6.1.4.1.10002"}, {"id": "b", "match_oid": "1.3.6.1.4.1.10002.1"}, {"id": "c", "match_oid": None}]
    assert snmptpl.suggest(ts, "1.3.6.1.4.1.10002.1") == "b" and snmptpl.suggest(ts, "1.3.6.1.4.1.100021") is None


def test_snmp_read_and_normalize_against_agent():
    tpl = {"id": "t1", "version": 3, **snmptpl.clean(UBNT)}
    a = Agent(versions=(0,))
    try:
        raw = extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=1)
        d = extdev.normalize_snmp(raw, tpl, None, now=1000.0)
        assert (d["name"], d["object_id"], d["location"], d["uptime"]) == ("Statek-CL", "1.3.6.1.4.1.10002.1", "Kravin AP", 3326962)
        assert d["template"] == {"id": "t1", "vendor": "Test", "model": "airMAX", "version": 3}
        assert [(i["index"], i["name"], i["up"], i["speed"], i["mac"]) for i in d["ifs"]] == [
            (2, "eth0", True, 1000000000, "68:D7:9A:BF:0C:E0"), (7, "ath0", False, 0, "68:D7:9A:BE:0C:E0")]
        assert d["ifs"][0]["rx_bps"] is None and d["ifs"][1]["out_err"] == 60 and d["macs"] == ["68:D7:9A:BE:0C:E0", "68:D7:9A:BF:0C:E0"]
        vals = {v["label"]: (v["value"], v["state"]) for v in d["values"]}
        assert vals == {"Frekvence": (5180, "ok"), "Volná paměť": (13.356, "warn"), "GPS": (0.0, "ok"), "Chybí": (None, "missing")}
        # the next poll after 60 s: the rate from the counter difference; a wrapped 32-bit counter is compensated
        a.table["1.3.6.1.2.1.2.2.1.10.2"] = bytes.fromhex("4104") + (3496240886 + 750000 - 2 ** 32).to_bytes(4, "big") \
            if 3496240886 + 750000 >= 2 ** 32 else bytes.fromhex("4104") + (3496240886 + 750000).to_bytes(4, "big")
        a.table["1.3.6.1.2.1.2.2.1.16.2"] = bytes.fromhex("4101") + bytes([5])                # 1922120602 → 5: wrapped
        d2 = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=1), tpl, d, now=1060.0)
        assert d2["ifs"][0]["rx_bps"] == 100000 and d2["ifs"][0]["tx_bps"] == round((2 ** 32 - 1922120602 + 5) * 8 / 60)
        # after a device restart (shorter uptime) the rate is skipped once; likewise after a long pause
        a.table["1.3.6.1.2.1.1.3.0"] = bytes.fromhex("4301") + bytes([9])
        d3 = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=1), tpl, d2, now=1120.0)
        assert d3["ifs"][0]["rx_bps"] is None and d3["uptime"] == 0
        assert extdev.normalize_snmp(raw, tpl, d, now=1000.0 + 3600)["ifs"][0]["rx_bps"] is None
        # without a template: only system data (a test before choosing a template)
        bare = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, None, timeout=1), None)
        assert bare["name"] == "Statek-CL" and bare["ifs"] == [] and bare["values"] == [] and bare["template"] is None
        with pytest.raises(extdev.ExtError, match="neodpovídá"):
            extdev.snmp_read("127.0.0.1", a.port, "jina", 1, tpl, timeout=0.3)
    finally:
        a.close()


def test_snmp_devices_templates_and_api(monkeypatch):
    db, name, settings, box, app, tid, sid = _env()
    a = Agent(versions=(0,))
    try:
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-statek")
        _lan(db, tid, sw)
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, device_id, device, port)
                          VALUES (%(t)s, %(s)s, '68:D7:9A:BF:0C:E0', %(d)s, 'sw-statek', 'ether2')""", {"t": tid, "s": sid, "d": sw})
        # network: queries to 192.168.93.53 go to the mocked agent
        real = extdev.snmp_read
        monkeypatch.setattr(extdev, "snmp_read", lambda host, port, comm, ver, tpl, timeout=2.0, **kw: real("127.0.0.1", a.port, comm, ver, tpl, 0.5, retries=1))
        c = _login(app)
        T = "/api/admin/snmp-templates"

        # 1) templates: two default ones, a new one has version 1, a content change bumps the version, a rename does not
        tl = c.get(T).json()
        assert tl["can_edit"] is True and {(t["vendor"], t["builtin"]) for t in tl["templates"]} == {("Obecné", True), ("Ubiquiti", True), ("MikroTik", True)}
        r = c.post(T, json_body=UBNT)
        assert r.status_code == 200, r.text
        t1 = r.json()["template"]
        assert (t1["version"], t1["used"], len(t1["items"])) == (1, 0, 4)
        assert c.post(T, json_body=UBNT).status_code == 400 and c.post(T, json_body={**UBNT, "model": ""}).status_code == 400
        r = c.put(f"{T}/{t1['id']}", json_body={**UBNT, "model": "airMAX AC"})
        assert r.json()["template"]["version"] == 1 and r.json()["template"]["model"] == "airMAX AC"
        items = UBNT["items"][:3]
        r = c.put(f"{T}/{t1['id']}", json_body={**UBNT, "model": "airMAX AC", "items": items})
        assert r.json()["template"]["version"] == 2
        assert c.put(f"{T}/00000000-0000-0000-0000-000000000009", json_body=UBNT).status_code == 404
        # a customer only reads templates (RLS), even if it got to writing
        with pytest.raises(Exception):
            with tenant_scope(db, tid) as tx:
                tx.execute("UPDATE snmp_template SET vendor = 'x' WHERE id = %(i)s", {"i": t1["id"]})
                assert tx.fetchone("SELECT vendor FROM snmp_template WHERE id = %(i)s", {"i": t1["id"]})["vendor"] == "x"

        # 2) test: without a template it suggests the one with the longest sysObjectID match (the built-in Ubiquiti has a longer prefix)
        base = f"/api/admin/tenants/{tid}/sites/{sid}/ext"
        body = {"kind": "snmp", "address": "192.168.93.53", "password": "public", "snmp_version": 1}
        r = c.post(base + "/probe", json_body=body)
        assert r.status_code == 200, r.text
        ub = next(t for t in tl["templates"] if t["vendor"] == "Ubiquiti")
        assert r.json()["template"] == ub["id"] and r.json()["summary"]["name"] == "Statek-CL" and r.json()["summary"]["ports"] == 2
        assert r.json()["generic"] is False
        # a device no template fits (Cisco): the generic built-in one, so it can be added right away
        a.table["1.3.6.1.2.1.1.2.0"] = snmp._oid("1.3.6.1.4.1.9.1.1208")
        r = c.post(base + "/probe", json_body=body)
        gen = next(t for t in tl["templates"] if t["vendor"] == "Obecné")
        assert r.json()["template"] == gen["id"] and r.json()["generic"] is True and r.json()["summary"]["ports"] == 2
        a.table["1.3.6.1.2.1.1.2.0"] = snmp._oid("1.3.6.1.4.1.10002.1")
        r = c.post(base + "/probe", json_body={**body, "template_id": t1["id"]})
        assert [v["label"] for v in r.json()["summary"]["values"]] == ["Frekvence", "Volná paměť", "GPS"]
        assert c.post(base + "/probe", json_body={**body, "password": "spatna"}).status_code == 400
        assert c.post(base + "/probe", json_body={**body, "snmp_version": 3}).status_code == 400
        # the device only does v1 (like SwOS and airOS), v2c stayed in the form: the test finds out and returns the version it answers to
        r = c.post(base + "/probe", json_body={**body, "snmp_version": 2})
        assert r.status_code == 200 and r.json()["snmp_version"] == 1 and r.json()["summary"]["name"] == "Statek-CL", r.text
        r = c.post(base + "/probe", json_body={**body, "password": "spatna", "snmp_version": 2})
        assert r.status_code == 400 and "na v1 ani v2c" in r.text

        # 3) adding: a template is mandatory; the community only wrapped; the address without port 161
        assert c.post(base, json_body=body).status_code == 400
        r = c.post(base, json_body={**body, "template_id": t1["id"]})
        assert r.status_code == 200, r.text
        eid = r.json()["id"]
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT kind, address, username, cert_fp, snmp_version, ciphertext FROM ext_device WHERE id = %(i)s", {"i": eid})
            assert (row["kind"], row["address"], row["username"], row["cert_fp"], row["snmp_version"]) == ("snmp", "192.168.93.53", None, None, 1)
            assert b"public" not in bytes(row["ciphertext"])
            au = tx.fetchone("SELECT after::text AS a FROM audit_log WHERE action = 'extdev.add'")["a"]
            assert "Test airMAX AC v2" in au and "public" not in au
        v = c.get(base).json()
        d = v["devices"][0]
        assert (d["kind"], d["name"], d["model"], d["ports"], d["ports_up"], d["snmp_version"]) == ("snmp", "Statek-CL", "Test airMAX AC", 2, 1, 1)
        assert d["where"] == {"device_id": sw, "device": "sw-statek", "port": "ether2"} and d["template"]["version"] == 2
        assert [f["code"] for f in v["findings"]] == ["value"] and "Volná paměť 13.356 MB je mimo meze (20 – …)" in v["findings"][0]["message"]
        assert "public" not in json.dumps(v) and v["links"] == []
        assert next(t for t in c.get(T).json()["templates"] if t["id"] == t1["id"])["used"] == 1
        assert c.delete(f"{T}/{t1['id']}").status_code == 400                                 # a template in use cannot be deleted

        # 4) worker polls: port rate from the counter difference, an alert from the template limit, an outage after the third failure
        with operator_scope(db) as tx:
            tx.execute("""UPDATE ext_device SET data = jsonb_set(data, '{at}', to_jsonb((data->>'at')::float8 - 60))""")
        a.table["1.3.6.1.2.1.2.2.1.10.2"] = bytes.fromhex("4104") + (3496240886 + 750000).to_bytes(4, "big")
        assert extdev.poll(db, box, force=True) == 1
        rate = c.get(base).json()["devices"][0]["ifs"][0]["rx_bps"]
        assert 90000 <= rate <= 100000, rate
        opened, _ = alerts.reconcile(db)
        assert {(x["kind"], x["subject"], str(x["device_id"])) for x in opened} == {("ext_value", "Statek-CL: Volná paměť", sw)}
        a.community = b"zmenena"
        for _ in range(3):
            assert extdev.poll(db, box, force=True) == 0
        v = c.get(base).json()
        assert v["devices"][0]["state"] == "error" and [f["code"] for f in v["findings"]] == ["down"]

        # 5) access change: a new community and another template; a wrong community changes nothing
        E = f"/api/admin/tenants/{tid}/ext/{eid}"
        assert c.put(E, json_body={"password": "spatna"}).status_code == 400
        gen = next(t for t in tl["templates"] if t["vendor"] == "Obecné")
        assert c.put(E, json_body={"password": "zmenena", "template_id": gen["id"]}).json()["ok"] is True
        d = c.get(base).json()["devices"][0]
        assert d["state"] == "ok" and d["model"] == "Obecné Porty a systém (IF-MIB)" and d["values"] == []
        assert c.delete(f"{T}/{t1['id']}").status_code == 200                                 # nobody uses it any more
        with operator_scope(db) as tx:
            acts = [x["action"] for x in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'snmptpl.%%' ORDER BY id")]
            assert acts == ["snmptpl.create", "snmptpl.update", "snmptpl.update", "snmptpl.delete"]
        assert c.delete(E).status_code == 200
    finally:
        a.close()
        drop_db(name)


def test_swos_counters_over_v1_and_template():
    """SwOS (CSS106, v2.16) answers SNMP v1 and still returns 64-bit counters – they are used. Values from its listing."""
    from test_snmp import _int, _oid, _tlv, _u
    t = {"1.3.6.1.2.1.1.1.0": _tlv(0x04, b"CSS106-1G-4P-1S SwOS v2.16"), "1.3.6.1.2.1.1.2.0": _oid("1.3.6.1.4.1.14988.2"),
         "1.3.6.1.2.1.1.3.0": _u(0x43, 333427655), "1.3.6.1.2.1.1.5.0": _tlv(0x04, b"SW-Velin")}
    for i, (nm, oper, hi, mac, cin, cout, err) in enumerate((("Uplink", 1, 1000, "D401C3581313", 675075406146, 2309765282134, 156),
                                                             ("SW-Velin", 2, 0, "D401C3581314", 104622802735, 52629787618, 0)), 1):
        t.update({f"1.3.6.1.2.1.2.2.1.2.{i}": _tlv(0x04, nm.encode()), f"1.3.6.1.2.1.2.2.1.5.{i}": _u(0x42, hi * 1000000),
                  f"1.3.6.1.2.1.2.2.1.6.{i}": _tlv(0x04, bytes.fromhex(mac)), f"1.3.6.1.2.1.2.2.1.7.{i}": _int(1), f"1.3.6.1.2.1.2.2.1.8.{i}": _int(oper),
                  f"1.3.6.1.2.1.2.2.1.10.{i}": _u(0x41, cin % 2 ** 32), f"1.3.6.1.2.1.2.2.1.14.{i}": _u(0x41, err),
                  f"1.3.6.1.2.1.2.2.1.16.{i}": _u(0x41, cout % 2 ** 32), f"1.3.6.1.2.1.2.2.1.20.{i}": _u(0x41, 0),
                  f"1.3.6.1.2.1.31.1.1.1.1.{i}": _tlv(0x04, nm.encode()), f"1.3.6.1.2.1.31.1.1.1.6.{i}": _u(0x46, cin),
                  f"1.3.6.1.2.1.31.1.1.1.10.{i}": _u(0x46, cout), f"1.3.6.1.2.1.31.1.1.1.15.{i}": _u(0x42, hi), f"1.3.6.1.2.1.31.1.1.1.18.{i}": _tlv(0x04, b"")})
    # MAC address table (BRIDGE-MIB): two addresses behind port 1, one behind port 2; bridge port 2 = ifIndex 2
    for i in (1, 2):
        t[f"1.3.6.1.2.1.17.1.4.1.2.{i}"] = _int(i)
    for mac, port in (("68:D7:9A:BE:0A:E1", 1), ("B4:FB:E4:68:AF:C5", 1), ("04:F4:1C:37:3D:BA", 2)):
        t["1.3.6.1.2.1.17.4.3.1.2." + ".".join(str(int(x, 16)) for x in mac.split(":"))] = _int(port)
    a = Agent(t, versions=(0,))
    try:
        tpl = {"id": "t", "vendor": "MikroTik", "model": "SwOS (porty)", "version": 1, "match_oid": "1.3.6.1.4.1.14988.2", "ports": True, "items": []}
        d = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=1), tpl, None, now=0.0)
        assert (d["name"], d["descr"], d["object_id"]) == ("SW-Velin", "CSS106-1G-4P-1S SwOS v2.16", "1.3.6.1.4.1.14988.2")
        assert [(i["name"], i["up"], i["speed"], i["hc"], i["in"], i["in_err"]) for i in d["ifs"]] == [
            ("Uplink", True, 1000000000, True, 675075406146, 156), ("SW-Velin", False, 0, True, 104622802735, 0)]
        assert snmptpl.suggest([tpl, {"id": "u", "match_oid": "1.3.6.1.4.1.10002.1"}], d["object_id"]) == "t"
        assert d["fdb"] == {"1": ["68:D7:9A:BE:0A:E1", "B4:FB:E4:68:AF:C5"], "2": ["04:F4:1C:37:3D:BA"]}
        a.table["1.3.6.1.2.1.31.1.1.1.6.1"] = _u(0x46, 675075406146 + 7_500_000_000)       # 1 Gb/s for a minute: 32 bits would overflow
        d2 = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=1), tpl, d, now=60.0)
        assert d2["ifs"][0]["rx_bps"] == 1_000_000_000
        # a nonsensical counter jump (more than the port can carry) is not shown as a rate
        a.table["1.3.6.1.2.1.31.1.1.1.6.1"] = _u(0x46, 675075406146 + 7_500_000_000 + 2 ** 40)
        d3 = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=1), tpl, d2, now=120.0)
        assert d3["ifs"][0]["rx_bps"] is None and d3["ifs"][0]["tx_bps"] == 0
    finally:
        a.close()


def _tree():
    n = lambda i, parent=None, pp=None, up=None, level=0, clients=(): {"id": i, "label": i, "kind": None, "parent": parent, "parent_port": pp,
                                                                       "uplink_port": up, "level": level, "clients": list(clients), "state": "adopted"}
    return n


def test_map_placement_of_links_and_snmp_devices():
    from mtcontroller import infra
    n = _tree()
    radio = {"mac": "68:D7:9A:BE:0D:09", "port": "ether5"}
    pc = {"mac": "AA:AA:AA:AA:AA:01", "port": "ether5"}
    link = {"key": "K1", "label": "MLtoKR", "sub": "MICH-AP-MLYN ↔ Kravin-CL", "where": {"device_id": "mlyn", "port": "ether5"}, "macs": [radio["mac"], "68:D7:9A:BE:0A:E1"],
            "names": ["MICH-AP-MLYN", "Kravin-CL"], "ips": ["192.168.93.50"], "signal": -75, "cap": 363285, "distance": 150, "bad": True}
    sw = {"id": "e9", "label": "SW-Velin", "sub": "MikroTik SwOS (porty)", "where": {"device_id": "kravin", "port": "ether3"}, "macs": ["D4:01:C3:58:13:13"],
          "names": ["SW-Velin"], "ips": ["192.168.93.64"], "ports": 6, "ports_up": 3, "bad": False}

    # 1) an estimated "unmanaged switch" on a port turns into a known link; the radio disappears from clients, a foreign client stays
    out = {"nodes": [n("mlyn", clients=[radio, pc]), n("kravin", "mlyn", "ether5", "ether1", 1), n("statek", "kravin", "ether8", "ether1", 2)]}
    assert infra.insert_unmanaged(out) == 1
    assert infra.place_ext(out, {"links": [link], "devs": [sw]}) == 2
    by = {x["id"]: x for x in out["nodes"]}
    hub = by["usw-mlyn-ether5"]
    assert hub["xt"]["type"] == "link" and hub["xt"]["key"] == "K1" and hub["guess"] is False and hub["label"] == "MLtoKR"
    assert hub["clients"] == [pc] and by["kravin"]["parent"] == "usw-mlyn-ether5"
    # an SNMP device with nothing behind it: a leaf under the port where it hangs
    leaf = by["xt-dev-e9"]
    assert (leaf["parent"], leaf["parent_port"], leaf["level"], leaf["xt"]["ports"], leaf["members"]) == ("kravin", "ether3", 3, 6, ["kravin"])

    # 2) without an estimate (no clients seen on the port): the node is inserted between parent and child, the levels shift
    out = {"nodes": [n("mlyn"), n("kravin", "mlyn", "ether5", "ether1", 1), n("statek", "kravin", "ether8", "ether1", 2)]}
    assert infra.insert_unmanaged(out) == 0 and infra.place_ext(out, {"links": [link], "devs": []}) == 1
    by = {x["id"]: x for x in out["nodes"]}
    assert by["kravin"]["parent"] == "xt-link-K1" and by["kravin"]["parent_port"] is None and by["xt-link-K1"]["parent"] == "mlyn"
    assert (by["xt-link-K1"]["level"], by["kravin"]["level"], by["statek"]["level"]) == (1, 2, 3)
    assert [x["id"] for x in out["nodes"]][:2] == ["mlyn", "xt-link-K1"]
    # 3) a port on a device that is not in the map: nothing happens
    assert infra.place_ext({"nodes": [n("jiny")]}, {"links": [link], "devs": [sw]}) == 0
    # 4) two links on the same port: the first turns the estimate, the second hangs beside it as a leaf
    out = {"nodes": [n("mlyn", clients=[radio, pc]), n("kravin", "mlyn", "ether5", "ether1", 1)]}
    infra.insert_unmanaged(out)
    infra.place_ext(out, {"links": [link, {**link, "key": "K2", "label": "Jiny"}], "devs": []})
    by = {x["id"]: x for x in out["nodes"]}
    assert by["usw-mlyn-ether5"]["xt"]["key"] == "K1" and by["xt-link-K2"]["parent"] == "mlyn" and by["kravin"]["parent"] == "usw-mlyn-ether5"

    # 5) a foreign switch with a MAC address table: the root has Uplink behind the port, the distribution and the AP behind other ports → it is the estimated
    # switch above them, even though the client overview "sees" its own MAC elsewhere (on the AP uplink)
    out = {"nodes": [n("gw", clients=[{"mac": "D4:01:C3:58:13:13", "port": "ether18"}, pc | {"port": "ether18"}]),
                     n("rozvodna", "gw", "ether18", "sfp1", 1), n("ap-zas", "gw", "ether18", "ether1", 1), n("vaha", "rozvodna", "ether3", "ether1", 2)]}
    assert infra.insert_unmanaged(out) == 1
    velin = {**sw, "where": {"device_id": "ap-zas", "port": "ether1"}, "behind": {"Uplink": ["gw", "jiny-nezname"], "Uplink DR3": ["rozvodna", "vaha"], "AP-Zasobniky": ["ap-zas"]}}
    assert infra.place_ext(out, {"links": [], "devs": [velin]}) == 1
    by = {x["id"]: x for x in out["nodes"]}
    hub = by["usw-gw-ether18"]
    assert hub["xt"]["id"] == "e9" and hub["label"] == "SW-Velin" and hub["guess"] is False and "xt-dev-e9" not in by
    assert hub["xt"]["uplink"] == "Uplink" and hub["xt"]["down"] == ["ap-zas: AP-Zasobniky", "rozvodna: Uplink DR3"]      # the scale is only behind the distribution
    assert by["rozvodna"]["parent"] == by["ap-zas"]["parent"] == "usw-gw-ether18" and [c["mac"] for c in hub["clients"]] == [pc["mac"]]
    # without an estimate above them (the only device behind the port): inserted between parent and child by the table, not by the MAC location
    out = {"nodes": [n("gw"), n("rozvodna", "gw", "ether18", "sfp1", 1)]}
    infra.place_ext(out, {"links": [], "devs": [{**velin, "where": None, "behind": {"Uplink": ["gw"], "Uplink DR3": ["rozvodna"]}}]})
    by = {x["id"]: x for x in out["nodes"]}
    assert by["rozvodna"]["parent"] == "xt-dev-e9" and (by["xt-dev-e9"]["parent"], by["xt-dev-e9"]["parent_port"]) == ("gw", "ether18")

    # 6) two links in a row on one root port (Mlýn —MLtoKR— Kravín —KRtoCL— Statek): the radios say what they have behind them.
    # The outer link has the switch in Kravín and the AP at Statek behind it, the inner one only the AP at Statek → they come out in a row, the AP under the inner one.
    rad = lambda m: {"mac": m, "port": "ether19"}
    out = {"nodes": [n("gw", clients=[rad("68:D7:9A:BE:0D:09"), rad("68:D7:9A:BE:0A:E1"), rad("B4:FB:E4:68:AF:C5"), rad("68:D7:9A:BE:0C:E0")]),
                     n("kr-sw", "gw", "ether19", "ether8", 1), n("st-ap01", "gw", "ether19", "ether1", 1), n("st-ap02", "gw", "ether19", "ether1", 1),
                     n("jinde", "gw", "ether2", "ether1", 1)]}
    assert infra.insert_unmanaged(out) == 1
    outer = {**link, "where": {"device_id": "gw", "port": "ether19"}, "sides": [{"wire": ["gw", "jinde"], "air": ["kr-sw", "st-ap01", "st-ap02"]}]}
    inner = {**link, "key": "K2", "label": "KRtoCL", "where": {"device_id": "gw", "port": "ether19"}, "macs": ["B4:FB:E4:68:AF:C5", "68:D7:9A:BE:0C:E0"],
             "sides": [{"wire": ["st-ap01", "st-ap02"], "air": ["gw", "kr-sw", "jinde"]}, {"wire": ["gw", "kr-sw"], "air": ["st-ap01", "st-ap02"]}]}
    assert infra.place_ext(out, {"links": [inner, outer], "devs": []}) == 2                 # the input order does not decide
    by = {x["id"]: x for x in out["nodes"]}
    first = by["usw-gw-ether19"]
    assert first["xt"]["key"] == "K1" and first["clients"] == []                              # the estimate turned into the outer link, the radios are not clients
    assert by["kr-sw"]["parent"] == "usw-gw-ether19" and by["xt-link-K2"]["parent"] == "usw-gw-ether19"
    assert by["st-ap01"]["parent"] == by["st-ap02"]["parent"] == "xt-link-K2" and by["jinde"]["parent"] == "gw"
    assert (first["level"], by["xt-link-K2"]["level"], by["st-ap01"]["level"]) == (1, 2, 3)
    # 7) the radio reports nothing managed behind the link → a leaf on the port, it does not claim the foreign port's descendants
    out = {"nodes": [n("gw"), n("kr-sw", "gw", "ether19", "ether8", 1)]}
    infra.place_ext(out, {"links": [{**link, "where": {"device_id": "gw", "port": "ether19"}, "sides": [{"wire": ["gw", "kr-sw"], "air": []}]}], "devs": []})
    by = {x["id"]: x for x in out["nodes"]}
    assert by["kr-sw"]["parent"] == "gw" and (by["xt-link-K1"]["parent"], by["xt-link-K1"]["parent_port"], by["xt-link-K1"]["members"]) == ("gw", "ether19", ["gw"])

    # topology: the link on an edge from the port; a neighbour the radio reported itself is not drawn twice
    nodes = [{"id": "mlyn", "label": "sw-mlyn", "managed": True}, {"id": "kravin", "label": "sw-kravin", "managed": True},
             {"id": "ext:Kravin-CL", "label": "Kravin-CL", "managed": False}, {"id": "ext:tiskarna", "label": "tiskarna", "managed": False}]
    edges = [{"a": "mlyn", "b": "kravin", "ports": {"mlyn": "ether5", "kravin": "ether1"}}, {"a": "mlyn", "b": "ext:Kravin-CL", "ports": {"mlyn": "ether5"}},
             {"a": "kravin", "b": "ext:tiskarna", "ports": {"kravin": "ether4"}}]
    infra.overlay_topology(nodes, edges, {"links": [link], "devs": [sw]})
    assert [x["id"] for x in nodes] == ["mlyn", "kravin", "ext:tiskarna", "xt-link-K1", "xt-dev-e9"]
    assert {"a": "mlyn", "b": "xt-link-K1", "ports": {"mlyn": "ether5"}} in edges and {"a": "xt-link-K1", "b": "kravin", "ports": {"kravin": "ether1"}} in edges
    assert {"a": "kravin", "b": "xt-dev-e9", "ports": {"kravin": "ether3"}} in edges and len(edges) == 4


def test_snmp_partial_read_keeps_last_known_ports():
    """The device answers but does not return the port table: it does not drop out, the ports stay from last time and it is visible what is missing."""
    tpl = {"id": "t1", "version": 3, **snmptpl.clean(UBNT)}
    a = Agent(versions=(0,))
    try:
        d1 = extdev.normalize_snmp(extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=0.1), tpl, None, now=1000.0)
        assert d1["partial"] == [] and len(d1["ifs"]) == 2 and d1["stats"]["lost"] == 0
        a.silent = ("1.3.6.1.2.1.2.2",)
        raw = extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=0.1)
        assert raw["failed"] == ["ports"] and raw["stats"]["lost"] >= 4 and "values" in raw
        d2 = extdev.normalize_snmp(raw, tpl, d1, now=1060.0)
        assert d2["partial"] == ["ports"] and [i["name"] for i in d2["ifs"]] == [i["name"] for i in d1["ifs"]]
        assert d2["ifs"][0]["in"] is None and d2["ifs"][0]["rx_bps"] is None and d2["name"] == "Statek-CL"
        assert [v["value"] for v in d2["values"]] == [v["value"] for v in d1["values"]]
        a.silent = ("1.3.6.1.2.1.1",)                          # not even system data: only that is an outage
        with pytest.raises(extdev.NoAnswer):
            extdev.snmp_read("127.0.0.1", a.port, "public", 1, tpl, timeout=0.05, budget=1)
    finally:
        a.close()


def test_topology_memory_survives_aged_out_and_failed_fdb():
    sw, ap = "48:A9:8A:00:00:01", "48:A9:8A:00:00:02"
    managed = {sw, ap}
    d = {"mode": "snmp", "fdb": {"1": [sw, "AA:BB:CC:00:00:09"], "3": [ap]}}
    k1 = extdev.remember_fdb(None, d, managed, 1000.0)
    assert k1 == {sw: {"p": "1", "t": 1000}, ap: {"p": "3", "t": 1000}}                 # foreign MACs are not remembered
    k2 = extdev.remember_fdb(k1, {"mode": "snmp", "fdb": {"1": [sw]}}, managed, 2000.0)   # ap dropped out of the table (ageing)
    assert k2[ap] == {"p": "3", "t": 1000} and k2[sw]["t"] == 2000
    assert extdev.remember_fdb(k2, {"mode": "snmp", "fdb": {}}, managed, 3000.0) == k2    # the table was not read
    moved = extdev.remember_fdb(k2, {"mode": "snmp", "fdb": {"2": [ap]}}, managed, 4000.0)
    assert moved[ap] == {"p": "2", "t": 4000}                                             # reconnected: the new place applies
    assert ap not in extdev.remember_fdb(k2, {"mode": "snmp", "fdb": {}}, managed, 1000.0 + 8 * 86400)
    assert extdev.remember_fdb(k2, {"mode": "snmp", "fdb": {}}, {sw}, 3000.0) == {sw: k2[sw]}   # the device is no longer managed
    air = extdev.remember_fdb(None, {"mode": "sta", "fdb": {sw: [2, 0], ap: [1, 1]}}, managed, 1000.0)
    assert air == {sw: {"p": [2, 0], "t": 1000}}                                          # an inconclusive observation says nothing
