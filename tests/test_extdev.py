"""Cizí zařízení (Ubiquiti airOS): převod stavu, složení spojů a zjištění, klient proti napodobenému airOS
přes skutečné HTTPS s připnutým certifikátem, uložení, dotazy workeru, alerty a API."""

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
    """Stav ve tvaru /status.cgi airOS 8.7 (zkráceno o pole, která nečteme) – hodnoty ze skutečného spoje."""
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
    # AP slyší stanici: očekávání je „ul“ (stanice → AP); stanice slyší AP: „dl“
    assert (ln["signal"], ln["signal_expect"], ln["remote_signal"], ln["remote_expect"]) == (-67, -55, -75, -66)
    assert (ln["cap_dl"], ln["cap_ul"], ln["cap_dl_expect"], ln["peer_fw"], ln["peer_mode"]) == (363285, 386100, 520000, "8.7.22", "sta")
    assert ln["peer"]["eth"] == {"speed": 1000, "duplex": True, "plugged": True, "cable_len": 26, "rx_errors": None, "tx_errors": None}
    sta = extdev.normalize(status("sta", name="Kravin-CL", own=STA_MAC, peer=AP_MAC, peer_name="MICH-AP-MLYN", signal=-76, remote_signal=-68))
    ln = sta["links"][0]
    assert (ln["signal"], ln["signal_expect"], ln["remote_signal"], ln["remote_expect"]) == (-76, -66, -68, -55)
    # rozbitý nebo cizí tvar nesmí spadnout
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
    assert ml["key"] == "68D79ABE0D09-68D79ABE0AE1" and ml["source"] == "a"        # bere se pohled AP
    assert (ml["ap"]["ext_id"], ml["sta"]["ext_id"]) == ("a", "b")
    assert (ml["ap"]["signal"], ml["ap"]["gap"], ml["sta"]["signal"], ml["sta"]["gap"]) == (-67, 12, -75, 9)
    codes = {(f["code"], f["subject"]) for f in b["findings"]}
    assert ("signal", "MICH-AP-MLYN ↔ Kravin-CL") in codes
    assert ("channel", "MLtoKR / KRtoCL") in codes
    assert ("firmware", "Kravin-AP ↔ Statek-CL") in codes
    assert not any(c == "signal" and "Kravin-AP" in s for c, s in codes)             # spoj v normě se nehlásí
    assert {f["code"] for f in ml["findings"]} == {"signal", "channel"}
    msg = next(f["message"] for f in b["findings"] if f["code"] == "signal")
    assert "o 12 dB horší" in msg and "MICH-AP-MLYN -67 dBm (čeká se -55)" in msg
    # málo paměti hlásí konec, který ji má (tady stanice viděná z AP – 29 MB, tedy nic)
    assert not any(f["code"] == "memory" for f in b["findings"])
    low = extdev.build([_row("a", status("ap", peer_free=7118848))])
    assert [f["subject"] for f in low["findings"] if f["code"] == "memory"] == ["Kravin-CL"]
    # jiný kanál = žádný souběh
    apart = extdev.build([ap, _row("c", status("ap", name="Kravin-AP", essid="KRtoCL", own="B4:FB:E4:68:AF:C5",
                                               peer="68:D7:9A:BE:0C:E0", peer_name="Statek-CL", freq=5500))])
    assert not any(f["code"] == "channel" for f in apart["findings"])


def test_build_down_and_lost_link():
    one_fail = extdev.build([_row("a", status("ap"), state="error", fails=1)])
    assert len(one_fail["links"]) == 1 and not any(f["code"] == "down" for f in one_fail["findings"])
    down = extdev.build([_row("a", status("ap"), state="error", fails=3)])
    assert down["links"] == [] and [f["code"] for f in down["findings"]] == ["down"]
    fresh = extdev.build([_row("a", status("ap", sta=False), lost=1)])
    assert fresh["findings"] == []                                                    # restart protistrany se nehlásí hned
    lost = extdev.build([_row("a", status("ap", sta=False), lost=3)])
    assert [(f["code"], f["severity"]) for f in lost["findings"]] == [("link_down", "critical")]


class FakeAirOS:
    def __init__(self):
        self.password = "tajne-heslo"
        self.logins = 0
        self.token = "t1"
        self.status = status("ap")
        self.bodies: list[str] = []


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
            if self.path != "/status.cgi":
                return self._send(404)
            if self.headers.get("Cookie") != f"AIROS_ABC={state.token}" or self.headers.get("X-CSRF-ID") != "csrf-1":
                return self._send(403, b"")
            self._send(200, json.dumps(state.status).encode(), [("Content-Type", "application/json")])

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
        assert state.bodies == []                                           # čtení otisku nic neposílá
        st = extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp, cache_key="k1")
        assert st["host"]["hostname"] == "MICH-AP-MLYN" and state.logins == 1
        extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp, cache_key="k1")
        assert state.logins == 1                                            # druhý dotaz jede na uloženou relaci
        state.token = "t2"                                                  # relace vypršela → jedno nové přihlášení
        extdev.airos_status("127.0.0.1", port, "dohled", "tajne-heslo", fp, cache_key="k1")
        assert state.logins == 2
        with pytest.raises(extdev.AuthFailed):
            extdev.airos_status("127.0.0.1", port, "dohled", "spatne", fp)
        # jiný certifikát, než je připnutý: spojení skončí dřív, než se pošle heslo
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
    """Místo sítě: adresa → stav; otisk je pro všechny stejný."""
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
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, device_id, device, port)
                          VALUES (%(t)s, %(s)s, %(m)s, %(d)s, 'sw-mlyn', 'ether5')""", {"t": tid, "s": sid, "m": AP_MAC, "d": sw})
        states = {"192.168.93.50": status("ap")}
        _fake_device(monkeypatch, states)
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/sites/{sid}/ext"
        body = {"kind": "airos", "address": "192.168.93.50", "username": "dohled", "password": "tajne-heslo"}

        # 1) zkouška: nejdřív jen otisk k potvrzení, s otiskem přihlášení a shrnutí
        r = c.post(base + "/probe", json_body=body)
        assert r.status_code == 200 and r.json()["need_pin"] is True, r.text
        assert r.json()["fingerprint_pretty"].startswith("AB:AB:")
        fp = r.json()["fingerprint"]
        r = c.post(base + "/probe", json_body={**body, "fingerprint": fp})
        assert r.json()["summary"] == {"name": "MICH-AP-MLYN", "model": "NanoStation 5AC loco", "fw": "8.7.22", "mode": "ap",
                                       "essid": "MLtoKR", "peers": [{"name": "Kravin-CL", "ip": "192.168.93.51"}]}
        assert c.post(base + "/probe", json_body={**body, "password": "spatne", "fingerprint": fp}).status_code == 400
        assert c.post(base + "/probe", json_body={**body, "address": "127.0.0.1"}).status_code == 400

        # 2) přidání: bez potvrzeného otisku ne; heslo jen zabalené; audit bez hesla
        assert c.post(base, json_body=body).status_code == 400
        r = c.post(base, json_body={**body, "fingerprint": fp})
        assert r.status_code == 200, r.text
        eid = r.json()["id"]
        assert c.post(base, json_body={**body, "fingerprint": fp}).status_code == 400          # stejná adresa podruhé
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT username, wrapped_key, ciphertext, cert_fp, state FROM ext_device WHERE id = %(i)s", {"i": eid})
            assert row["cert_fp"] == fp and row["state"] == "ok"
            assert b"tajne-heslo" not in bytes(row["ciphertext"]) and b"tajne-heslo" not in bytes(row["wrapped_key"])
            au = tx.fetchall("SELECT action, after::text AS after FROM audit_log WHERE action LIKE 'extdev.%%'")
            assert [a["action"] for a in au] == ["extdev.add"] and "tajne" not in au[0]["after"]

        # 3) seznam: přidané zařízení + protistrana „přes“ něj; místo na portu MikroTiku podle MAC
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

        # 4) dotazy workeru: stav, vzorek po pěti minutách jen jeden, výpadek až po třetím neúspěchu
        assert extdev.poll(db, box, force=True) == 1
        assert extdev.poll(db, box, force=True) == 1
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM ext_sample")["n"] == 1
            tx.execute("UPDATE ext_sample SET at = at - interval '10 minutes'")
        assert extdev.poll(db, box) == 0                                                   # ještě není na řadě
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

        # 5) spoj bez protistrany: hlásí se až po dvou minutách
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

        # 6) změna přístupu: nejdřív otisk k potvrzení, pak uložení; špatné heslo nic nezmění
        r = c.put(f"/api/admin/tenants/{tid}/ext/{eid}", json_body={})
        assert r.json() == {"need_pin": True, "fingerprint": fp, "fingerprint_pretty": extdev.pretty_fp(fp), "changed": False}
        assert c.put(f"/api/admin/tenants/{tid}/ext/{eid}", json_body={"fingerprint": fp, "password": "spatne"}).status_code == 400
        assert c.put(f"/api/admin/tenants/{tid}/ext/{eid}", json_body={"fingerprint": fp}).json()["ok"] is True

        # 7) jiný zákazník zařízení nevidí; odebrání smaže i vzorky a zapíše audit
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
