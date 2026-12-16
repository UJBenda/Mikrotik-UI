"""VPN for clients (WireGuard): gateway model, reconcile, exceptions by address lists, clients and PSK."""
from __future__ import annotations

import base64
import copy
import os

from mtcontroller import fwmatrix, gwcfg, switchcfg, vpn
from test_gwcfg import INTENT, INTENT_RAW, INV, _build, managed_inv

SRV = {"name": "Technici", "slug": "tech", "zone": "VPN-TECH", "iface": "wg-tech", "port": 51821,
       "address": "10.250.5.1/26", "pool": "10.250.5.0/26", "mtu": 1420, "admin": True}


def _gw(vpn_list=None):
    return {"device_id": "x", "wan": {"mode": "dhcp", "vlan": None}, "dhcp": {}, "vpn": vpn_list or []}


def test_model_zone_and_admin():
    m = _build(gw=_gw([SRV]))
    g = m["gw"]
    assert g["zones"]["VPN-TECH"] == ["wg-tech"] and "10.250.5.0/26" in g["admin"]
    pol = {(p["src"], p["dst"]): p["action"] for p in g["policies"]}
    # default: VPN to the internet yes, to internal networks no (only via the matrix)
    assert pol.get(("VPN-TECH", "WAN")) == "accept" and ("VPN-TECH", "LAN") not in pol
    assert g["cells"]["VPN-TECH>LAN"]["action"] == "drop"


def test_reconcile_new_server_and_removal():
    base = managed_inv(_build(gw=_gw()))
    m = _build(base, gw=_gw([SRV]))
    r = switchcfg.reconcile(base, m)
    a = r["apply"]
    assert '/interface list add name="VPN-TECH"' in a
    assert '/interface wireguard add name="wg-tech" listen-port=51821 mtu=1420 comment="mtc-vpn"' in a
    assert '/ip address add address="10.250.5.1/26" interface="wg-tech"' in a
    assert '/interface list member add list="VPN-TECH" interface="wg-tech"' in a
    assert 'chain=input action=accept protocol=udp dst-port=51821 comment="mtc-fw: wireguard wg-tech"' in a
    assert "new-mss=clamp-to-pmtu" in a and 'in-interface="wg-tech"' in a
    assert '"mtc-fw: VPN-TECH -> VPN-TECH"' not in a          # clients do not see each other
    assert a.index("wireguard add") < a.index("member add list=\"VPN-TECH\"")
    assert any("VPN server Technici" in c for c in r["changes"])
    # gateway after deployment: nothing more
    inv = managed_inv(m)
    inv["wg"] = [{"name": "wg-tech", "listen-port": "51821", "mtu": "1420", "comment": "mtc-vpn"}]
    inv["addresses"].append({"address": "10.250.5.1/26", "interface": "wg-tech"})
    inv["fw_filter"].insert(0, {"chain": "input", "action": "accept", "dst-port": "51821", "comment": "mtc-fw: wireguard wg-tech"})
    inv["fw_mangle"] = [{"comment": "mtc-fw: mss wg-tech"}]
    for c in ("mtc-fw: bez fasttrack wg-tech", "mtc-fw: input sluzby VPN-TECH"):
        inv["fw_filter"].insert(0, {"chain": "forward", "action": "accept", "comment": c})
    import hashlib
    src = gwcfg.vpn_watch_script([])
    inv["scripts"] = [{"name": "mtc-vpn-watch", "comment": f"mtc-vpn v{hashlib.sha256(src.encode()).hexdigest()[:8]}"}]
    r = switchcfg.reconcile(inv, m)
    assert "wg-tech" not in r["apply"] and "VPN" not in r["apply"], r["apply"]
    # port change
    m2 = _build(inv, gw=_gw([{**SRV, "port": 51900}]))
    a2 = switchcfg.reconcile(inv, m2)["apply"]
    assert 'wireguard set [find name="wg-tech"] listen-port=51900' in a2 and "dst-port=51900" in a2
    # removed server: clients, lists, rules, interface gone
    m3 = _build(inv, gw=_gw())
    r3 = switchcfg.reconcile(inv, m3)
    a3 = r3["apply"]
    assert 'peers remove [find interface="wg-tech"]' in a3 and 'wireguard remove [find name="wg-tech"]' in a3
    assert 'address-list remove [find list~"^wg-tech(-|$)"]' in a3


def test_bootstrap_has_vpn_server():
    m = _build(gw=_gw([SRV]))
    s = "\n".join(gwcfg.config_lines(m))
    assert s.index('wireguard add name="wg-tech"') < s.index('member add list="VPN-TECH"')
    assert '"mtc-fw: VPN-TECH -> VPN-TECH"' not in s


def test_matrix_exception_by_address_list():
    cell = fwmatrix.clean_cell({"action": "drop", "exceptions": [
        {"src": "list:wg-tech-petr-notebook", "dst": "10.10.0.5", "service": "rdp"},
        {"src": "list:wg-tech", "service": "web"}]})
    assert cell["exceptions"][0]["src"] == "list:wg-tech-petr-notebook"
    p = {"src": "VPN-TECH", "dst": "LAN", **cell}
    lines, _fwd = fwmatrix.pair_lines(p)
    assert 'src-address-list="wg-tech-petr-notebook" dst-address="10.10.0.5" protocol=tcp dst-port=3389' in lines[0]
    rows = [{"action": "accept", "src-address-list": "wg-tech-petr-notebook", "dst-address": "10.10.0.5",
             "protocol": "tcp", "dst-port": "3389"},
            {"action": "accept", "src-address-list": "wg-tech-petr-notebook", "dst-address": "10.10.0.5",
             "protocol": "udp", "dst-port": "3389"},
            {"action": "accept", "src-address-list": "wg-tech", "protocol": "tcp", "dst-port": "80,443"},
            {"action": "drop"}]
    fwd = {"action": "jump", "jump-target": "mtc-VPN-TECH-LAN"}
    assert fwmatrix.pair_signature(p) == fwmatrix.rows_signature(fwd, rows)
    assert "src-address-list=" in fwmatrix.row_line(rows[0])
    import pytest
    for bad in ("list:Wg Tech", "list:", "list:x;y"):
        with pytest.raises(fwmatrix.MatrixError):
            fwmatrix.clean_cell({"action": "drop", "exceptions": [{"src": bad, "service": "web"}]})


def test_slug_and_names():
    assert vpn.slugify("Petr Dvořák · notebook", 36) == "petr-dvorak-notebook"
    assert vpn.zone("tech") == "VPN-TECH" and vpn.client_list("tech", "petr-nb") == "wg-tech-petr-nb"


def _key():
    return base64.b64encode(os.urandom(32)).decode()


def _setup():
    """Managed gateway with the gateway firewall (state after takeover) via the DB."""
    from test_modules import _adopted, _env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid = _env()
    gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "GW")
    with operator_scope(db) as tx:
        tx.execute("UPDATE device SET role = 'gateway', model = 'RB5009UG+S+', managed_at = now() WHERE id = %(d)s", {"d": gw})
        tx.execute("""INSERT INTO site_policy (tenant_id, site_id, module, data) VALUES (%(t)s, %(s)s, 'intent', %(i)s),
                      (%(t)s, %(s)s, 'gateway', %(g)s)""",
                   {"t": tid, "s": sid, "i": INTENT,
                    "g": {"device_id": gw, "wan": {"mode": "dhcp", "port": "ether1", "vlan": None}, "dhcp": {}}})
    inventory.store(db, tid, gw, managed_inv(_build(gw=_gw())), [])
    return db, name, settings, box, app, tid, sid, gw


def test_api_servers_clients_psk():
    from helpers import drop_db
    from test_flow import _device_post, _login

    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/vpn"
        v = c.get(B).json()
        assert v["editable"] and v["servers"] == [] and v["gateway"]["id"] == gw
        bad = {"name": "Technici", "port": 51821, "pool": "10.10.0.0/24", "endpoint": "gw.example.cz"}
        r = c.post(B + "/servers", json_body=bad)
        assert r.status_code == 400 and "překrývá" in r.json()["detail"]
        for b in ({**bad, "pool": "10.250.5.0/26", "port": 8291}, {**bad, "pool": "8.8.8.0/24"},
                  {**bad, "pool": "10.250.5.0/26", "endpoint": "bad host!"}):
            assert c.post(B + "/servers", json_body=b).status_code == 400, b
        r = c.post(B + "/servers", json_body={**bad, "pool": "10.250.5.0/26", "admin": True})
        assert r.status_code == 201, r.text
        srv = r.json()
        assert srv["slug"] == "technici" and srv["apply"]["devices"][0].get("plan_id"), srv
        script = _plan(db, srv["apply"]["devices"][0]["plan_id"])
        assert 'wireguard add name="wg-technici" listen-port=51821' in script and 'name="VPN-TECHNICI"' in script
        # a second server with the same port is not allowed
        assert c.post(B + "/servers", json_body={**bad, "name": "Jiný", "pool": "10.250.6.0/26"}).status_code == 400
        # client: keys from the "browser", PSK only encrypted, a token in the script
        pub, psk = _key(), _key()
        r = c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "Petr Dvořák", "device": "notebook",
                                              "public_key": pub, "psk": psk, "expires": "2099-12-31"})
        assert r.status_code == 201, r.text
        cl = r.json()
        assert cl["address"] == "10.250.5.2" and cl["slug"] == "petr-dvorak-notebook" and cl["endpoint"] == "gw.example.cz:51821"
        assert cl["allowed"] == ["10.250.5.0/26"] and cl["dns"] == "10.250.5.1"
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT psk_enc, allowed FROM vpn_client WHERE id = %(i)s", {"i": cl["id"]})
            p = tx.fetchone("SELECT script, revert_script, module, status FROM config_plan WHERE id = %(i)s", {"i": cl["plan_id"]})
        assert psk.encode() not in bytes(row["psk_enc"]) and base64.b64decode(psk) not in bytes(row["psk_enc"])
        assert psk not in p["script"] and "__MTC_WGPSK_" in p["script"] and p["module"] == "vpn"
        assert f'public-key="{pub}"' in p["script"] and 'list="wg-technici-petr-dvorak-notebook" address=10.250.5.2' in p["script"]
        assert "start-date=2099-12-31" in p["script"] and p["status"] == "queued"
        # delivery to the gateway: PSK substituted only now
        with operator_scope(db) as tx:
            body = vpn.fill_secrets(tx, box, p["script"])
            rv = vpn.fill_secrets(tx, box, p["revert_script"])
        assert f'preshared-key="{psk}"' in body and "__MTC_WGPSK_" not in body and rv == p["revert_script"]
        body.encode("ascii")
        # delivery: first the server plan (gateway reconcile), then the client – after the first is confirmed
        assert 'name="wg-technici"' in _device_post(app, "/api/checkin", "key-GW1", {"sstp": "up"}).text
        # the same key twice is not allowed; a bad key is not allowed
        assert c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "X", "public_key": pub, "psk": _key()}).status_code == 400
        assert c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "X", "public_key": "abc", "psk": _key()}).status_code == 400
        # a matrix exception for the client → the client also has the exception target in its configuration; an older client is "outdated"
        r2 = c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "Jana", "public_key": _key(), "psk": _key()})
        assert r2.json()["address"] == "10.250.5.3"
        Z = f"/api/admin/tenants/{tid}/sites/{sid}/zone-policy"
        cell = {"action": "drop", "exceptions": [{"src": "list:wg-technici-petr-dvorak-notebook", "dst": "10.10.0.5", "service": "rdp"}]}
        r = c.put(Z, json_body={"src": "VPN-TECHNICI", "dst": "LAN", "cell": cell, "preview": True})
        assert r.status_code == 200 and 'src-address-list="wg-technici-petr-dvorak-notebook"' in r.json()["apply"], r.text
        assert c.put(Z, json_body={"src": "VPN-TECHNICI", "dst": "LAN", "cell": cell}).status_code == 200
        v = c.get(B).json()
        assert [x["person"] for x in v["clients"]] == ["Jana", "Petr Dvořák"]
        petr, jana = v["clients"][1], v["clients"][0]
        assert petr["outdated"] and "10.10.0.5/32" in petr["allowed_now"] and not jana["outdated"]
        assert petr["list"] == "wg-technici-petr-dvorak-notebook"
        assert v["servers"][0]["clients"] == 2 and v["servers"][0]["on_gateway"] is False
        # removing all of a person's devices with one plan; revert brings them back (with the PSK token)
        r = c.post(B + "/revoke", json_body={"ids": [cl["id"]]})
        assert r.status_code == 200 and r.json()["revoked"] == 1, r.text
        with operator_scope(db) as tx:
            p = tx.fetchone("SELECT script, revert_script FROM config_plan WHERE id = %(i)s", {"i": r.json()["plan_id"]})
            a = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action IN ('vpn.client_add', 'vpn.client_revoke', 'vpn.server_save')")
        assert 'peers remove [find comment="mtc-vpn ' in p["script"] and "__MTC_WGPSK_" in p["revert_script"] and a["n"] == 4
        assert c.post(B + "/revoke", json_body={"ids": [cl["id"]]}).status_code == 404
        # a server with clients cannot be removed
        assert c.delete(B + f"/servers/{srv['id']}").status_code == 400
    finally:
        drop_db(name)


def _plan(db, pid):
    from mtcontroller.db import operator_scope

    with operator_scope(db) as tx:
        return tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": pid})["script"]


def _store_wg(db, tid, gw, peers=None, pubkey="S" * 43 + "="):
    from mtcontroller import inventory
    from mtcontroller.db import operator_scope

    with operator_scope(db) as tx:
        for sec, data in (("wg", [{"name": "wg-technici", "listen-port": "51821", "public-key": pubkey, "comment": "mtc-vpn",
                                   "running": "true"}]), ("wg_peers", peers or [])):
            tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                          ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
                       {"t": tid, "d": gw, "s": sec, "v": data})
        tx.execute("UPDATE device SET inventory_at = now() WHERE id = %(d)s", {"d": gw})


def _server(c, B, **kw):
    r = c.post(B + "/servers", json_body={"name": "Technici", "port": 51821, "pool": "10.250.5.0/26", "endpoint": "gw.example.cz", **kw})
    assert r.status_code == 201, r.text
    return r.json()


def test_invite_extras_and_watch():
    from helpers import AsgiClient, drop_db
    from test_flow import _login

    from mtcontroller import alerts, vpnwatch
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/vpn"
        srv = _server(c, B, on_misuse="disable", svc_ping=False)
        script = _plan(db, srv["apply"]["devices"][0]["plan_id"])
        assert "mtc-fw: bez ping VPN-TECHNICI" in script and 'name="mtc-vpn-watch"' in script and '{\\"wg-technici\\"=true}' in script
        _store_wg(db, tid, gw)
        # invitation: link and code only in the response, fingerprints in the DB
        r = c.post(B + "/invites", json_body={"server_id": srv["id"], "person": "Eva Malá", "device": "notebook",
                                              "limit_mbps": 20, "hours": {"days": ["mon", "tue"], "from": "07:00", "to": "18:00", "enforce": True}})
        assert r.status_code == 201, r.text
        inv = r.json()
        token, code = inv["url"].rsplit("/", 1)[1], inv["code"]
        assert inv["url"].startswith("https://checkin.test/vpn/i/") and len(code) == 6
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT token_hash, code_hash FROM vpn_invite")
        assert token not in str(row) and code not in str(row)
        pub = AsgiClient(app, "checkin.test")
        assert pub.get(f"/vpn/i/{token}").status_code == 200 and "Eva Malá · notebook" in pub.get(f"/vpn/i/{token}").text
        assert AsgiClient(app, "admin.test").get(f"/vpn/i/{token}").status_code == 404       # only the check-in hostname
        assert pub.get("/vpn/static/wgkit.js").status_code == 200 and pub.get("/vpn/static/app.js").status_code == 404
        bad = "000000" if code != "000000" else "111111"
        r = pub.post(f"/vpn/i/{token}", json_body={"code": bad, "public_key": _key(), "psk": _key()})
        assert r.status_code == 400 and "zbývá pokusů: 4" in r.json()["detail"]
        k = _key()
        r = pub.post(f"/vpn/i/{token}", json_body={"code": code, "public_key": k, "psk": _key()})
        assert r.status_code == 200, r.text
        cl = r.json()
        assert cl["server_public_key"] == "S" * 43 + "=" and cl["address"] == "10.250.5.2" and cl["endpoint"] == "gw.example.cz:51821"
        assert pub.post(f"/vpn/i/{token}", json_body={"code": code, "public_key": _key(), "psk": _key()}).status_code == 400
        assert pub.get(f"/vpn/i/{token}").status_code == 404
        with operator_scope(db) as tx:
            cid = str(tx.fetchone("SELECT id FROM vpn_client WHERE public_key = %(k)s", {"k": k})["id"])
            p = tx.fetchone("SELECT script, status FROM config_plan WHERE module = 'vpn' ORDER BY id DESC LIMIT 1")
            bc = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'vpn.invite_bad_code'")["n"]
        assert "max-limit=20M/20M" in p["script"] and "time=7h-18h,mon,tue" in p["script"] and p["status"] == "queued" and bc == 1
        # 5 wrong codes = link invalidated
        t2 = c.post(B + "/invites", json_body={"server_id": srv["id"], "person": "X"}).json()
        tok2 = t2["url"].rsplit("/", 1)[1]
        wrong = "000000" if t2["code"] != "000000" else "111111"
        for _ in range(5):
            pub.post(f"/vpn/i/{tok2}", json_body={"code": wrong, "public_key": _key(), "psk": _key()})
        assert pub.post(f"/vpn/i/{tok2}", json_body={"code": t2["code"], "public_key": _key(), "psk": _key()}).status_code == 400
        # client edit, disabling / enabling the key
        r = c.patch(B + f"/clients/{cid}", json_body={"limit_mbps": 50, "hours": None})
        assert r.status_code == 200, r.text
        s2 = _plan(db, r.json()["plan_id"])
        assert "max-limit=50M/50M" in s2 and "time=" not in s2.split("queue simple add")[1]
        r = c.patch(B + f"/clients/{cid}", json_body={"enabled": False})
        assert 'peers disable [find comment="mtc-vpn ' in _plan(db, r.json()["plan_id"])
        assert c.patch(B + f"/clients/{cid}", json_body={"enabled": True}).status_code == 200
        # watching: connection from two places → suspicion, a server with the disable reaction → plan to disable the key
        hexid = cid.replace("-", "")
        for ep in ("89.24.1.2", "185.1.2.3", "89.24.1.2"):
            _store_wg(db, tid, gw, [{"comment": f"mtc-vpn {hexid}", "last-handshake": "20s", "current-endpoint-address": ep,
                                     "rx": "1000", "tx": "2000"}])
            vpnwatch.tick(db, settings, box)
        v = c.get(B).json()
        me = next(x for x in v["clients"] if x["id"] == cid)
        assert me["flag"]["kind"] == "two_places" and len(v["sessions"]) == 3, (me, v["sessions"])
        with operator_scope(db) as tx:
            p = tx.fetchone("SELECT script FROM config_plan WHERE module = 'vpn' ORDER BY id DESC LIMIT 1")
            assert "peers disable" in p["script"]
            act = [a for a in alerts.conditions(tx) if a.kind == "vpn_misuse"]
        assert act and "Eva Malá" in act[0].message
        assert c.patch(B + f"/clients/{cid}", json_body={"flag": None}).status_code == 200
        assert c.get(B).json()["clients"][0]["flag"] is None
        # a new configuration instead of the old one: the old client is removed once the new one connects
        r = c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "Eva Malá", "device": "notebook",
                                              "public_key": _key(), "psk": _key(), "replaces": cid})
        assert r.status_code == 201, r.text
        new = r.json()["id"]
        _store_wg(db, tid, gw, [{"comment": f"mtc-vpn {new.replace('-', '')}", "last-handshake": "5s",
                                 "current-endpoint-address": "89.24.1.2", "rx": "1", "tx": "1"}])
        vpnwatch.tick(db, settings, box)
        with operator_scope(db) as tx:
            st = tx.fetchone("SELECT state FROM vpn_client WHERE id = %(i)s", {"i": cid})["state"]
            rp = tx.fetchone("SELECT replaces FROM vpn_client WHERE id = %(i)s", {"i": new})["replaces"]
        assert st == "revoked" and rp is None
    finally:
        drop_db(name)


def test_hours_and_extras_lines():
    import datetime as dt

    c = {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "slug": "x", "address": "10.250.5.9", "public_key": "A" * 43 + "=",
         "limit_mbps": 10, "hours": vpn.validate_hours({"days": ["fri", "mon"], "from": "07:30", "to": "18:00", "enforce": True})}
    L = "\n".join(vpn._extra_lines(c))
    assert "time=7h30m-18h,mon,fri" in L and "chain=mtc-vpn-h-1b4e28ba2fa1 action=drop" in L and "max-limit=10M/10M" in L
    import pytest
    for bad in ({"days": [], "from": "07:00", "to": "18:00"}, {"days": ["mon"], "from": "18:00", "to": "07:00"}):
        with pytest.raises(Exception):
            vpn.validate_hours(bad)
    from mtcontroller import vpnwatch
    h = {"days": ["mon"], "from": "07:00", "to": "18:00"}
    mon = dt.datetime(2026, 12, 7, 10, 0, tzinfo=dt.timezone.utc)
    assert not vpnwatch.outside_hours(h, mon) and vpnwatch.outside_hours(h, mon + dt.timedelta(days=1))
    assert vpnwatch.secs("1d2h3m4s") == 93784 and vpnwatch.secs(None) is None


def test_endpoint_modes_ddns_reconcile():
    import pytest

    from mtcontroller.services import ServiceError

    base = {"name": "T", "port": 51821, "pool": "10.250.5.0/26"}
    for bad in ({"endpoint_mode": "ip", "endpoint": "10.0.0.1"}, {"endpoint_mode": "ip", "endpoint": "100.64.1.1"},
                {"endpoint_mode": "name", "endpoint": "1.2.3.4"}, {"endpoint_mode": "x"}):
        with pytest.raises(ServiceError):
            vpn.validate_server({**base, **bad}, _NoTx(), "s")
    assert vpn.validate_server({**base, "endpoint_mode": "ddns", "endpoint": "zbytek"}, _NoTx(), "s")["endpoint"] == ""
    assert vpn.validate_server({**base, "endpoint_mode": "ip", "endpoint": "193.165.120.202"}, _NoTx(), "s")["endpoint_mode"] == "ip"
    # DDNS: the reconcile enables IP Cloud (revert restores the original state) when it is off
    inv = managed_inv(_build(gw=_gw()))
    inv["cloud"] = {"ddns-enabled": "false", "dns-name": "", "public-address": "100.71.4.18"}
    r = switchcfg.reconcile(inv, _build(inv, gw=_gw([{**SRV, "ddns": True}])))
    assert "/ip cloud set ddns-enabled=yes" in r["apply"] and "/ip cloud set ddns-enabled=no" in r["revert"]
    assert any("cloud.mikrotik.com" in c for c in r["changes"])
    inv["cloud"]["ddns-enabled"] = "true"
    assert "ip cloud" not in switchcfg.reconcile(inv, _build(inv, gw=_gw([{**SRV, "ddns": True}])))["apply"]
    # without DDNS the cloud is left alone (only the admin disables it)
    assert "ip cloud" not in switchcfg.reconcile(inv, _build(inv, gw=_gw([SRV])))["apply"]
    # CGNAT: the public address by the cloud is not on the gateway
    inv["addresses"] = inv["addresses"] + [{"address": "100.71.4.18/22", "interface": "lte1"},
                                           {"address": "193.165.120.202/29", "interface": "ether1"}]
    inv["cloud"]["public-address"] = "193.165.120.202"
    cv = vpn.cloud_view(inv)
    assert cv["enabled"] and cv["behind_nat"] is False and {x["kind"] for x in cv["links"]} == {"public", "cgnat"}
    t = vpn.port_targets({"endpoint": "vpn.firma.cz", "endpoint_mode": "name", "port": 51821}, inv,
                         resolve=lambda *a: [(0, 0, 0, "", ("193.165.120.202", 51821))])
    assert [(x["address"], x["kind"]) for x in t] == [("193.165.120.202", "endpoint"), ("100.64.3.7", "cgnat"), ("100.71.4.18", "cgnat")]
    # the name points elsewhere: the controller sends nothing there
    t = vpn.port_targets({"endpoint": "vpn.jinde.cz", "endpoint_mode": "name", "port": 51821}, inv,
                         resolve=lambda *a: [(0, 0, 0, "", ("8.8.8.8", 51821))])
    assert ("8.8.8.8", "elsewhere") in [(x["address"], x["kind"]) for x in t]
    assert all(x["kind"] != "endpoint" for x in t)


class _NoTx:
    def fetchall(self, *a, **k):
        return []

    def fetchone(self, *a, **k):
        return None


class _FakeApi:
    def __init__(self, arrive=True):
        self.n, self.arrive = 100, arrive

    def get(self, path, **params):
        return [{"comment": params.get("comment"), "packets": str(self.n)}]

    def hit(self, addr, port):
        if self.arrive and addr != "89.24.1.9":
            self.n += 1


def test_port_test_mail_invite_rotation():
    import datetime as dt

    from helpers import drop_db
    from test_flow import _login

    from mtcontroller import inventory, vpnwatch
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/vpn"
        srv = _server(c, B, endpoint_mode="ip", endpoint="193.165.120.202")
        assert srv["endpoint_mode"] == "ip"
        _store_wg(db, tid, gw)
        # port test: rule on the gateway (counter) + uplink addresses
        with operator_scope(db) as tx:
            tx.execute("""INSERT INTO device_inventory (tenant_id, device_id, section, data) VALUES (%(t)s, %(d)s, 'addresses', %(v)s)
                          ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data""",
                       {"t": tid, "d": gw, "v": [{"address": "193.165.120.202/29", "interface": "ether1"},
                                                 {"address": "89.24.1.9/24", "interface": "ether2"},
                                                 {"address": "100.71.4.18/22", "interface": "lte1"}]})
        api = _FakeApi()
        res = vpn.port_test(db, box, tid, sid, srv["id"], None, None, send=api.hit, sleep=lambda s: None, api=api)
        got = {x["address"]: x["arrived"] for x in res["results"]}
        assert got == {"193.165.120.202": 3, "89.24.1.9": 0, "100.71.4.18": None}, res
        assert c.get(B).json()["servers"][0]["port_test"]["results"][0]["arrived"] == 3
        r = c.post(B + f"/servers/{srv['id']}/port-test")
        assert r.status_code == 400 and "právě proběhl" in r.json()["detail"]
        # invitation by e-mail: not possible without an e-mail target; with a target the link goes out, the code is not in the e-mail
        body = {"server_id": srv["id"], "person": "Jana Nováková", "device": "mobil", "email": "jana@firma.cz", "mail": True}
        r = c.post(B + "/invites", json_body=body)
        assert r.status_code == 400 and "e-mailový cíl" in r.json()["detail"]
        from mtcontroller.config import NotifyTarget

        sent = []
        settings.notify.append(NotifyTarget(name="posta", kind="email", url="smtps://mtc@mail.firma.cz:465",
                                            secret_file="/dev/null", mail_from="mtc@firma.cz", mail_to=["it@firma.cz"]))
        res = vpn.create_invite(db, settings, tid, sid, {**body, "rotate_days": 180}, None, None, box,
                                smtp=lambda t, m: sent.append(m))
        assert res["mailed"] and len(sent) == 1
        m = sent[0]
        txt = m.get_content()
        assert m["To"] == "jana@firma.cz" and res["url"] in txt and res["code"] not in txt and res["code"] not in m["Subject"]
        assert c.post(B + "/invites", json_body={**body, "email": "spatne"}).status_code == 400
        assert c.post(B + "/invites", json_body={**body, "mail": False, "email": "", "rotate_days": 90}).status_code == 400
        # the employee opens the link → the client has an e-mail and key rotation
        from helpers import AsgiClient

        pub = AsgiClient(app, "checkin.test")
        token = res["url"].rsplit("/", 1)[1]
        # page in the browser's language: only the page texts as JSON (CSP does not run it), server error translated
        de = pub.get(f"/vpn/i/{token}", headers={"accept-language": "de-DE,de;q=0.9,cs;q=0.5"}).text
        assert '<html lang="de">' in de and 'id="mtc-i18n"' in de and "Bestätigungscode" in de and "Jana Nováková · mobil" in de
        assert 'id="mtc-i18n"' not in pub.get(f"/vpn/i/{token}", headers={"accept-language": "cs"}).text
        assert '<html lang="en">' in pub.get(f"/vpn/i/{token}", headers={"accept-language": "fr"}).text
        bad = "000000" if res["code"] != "000000" else "111111"
        r = pub.post(f"/vpn/i/{token}", json_body={"code": bad, "public_key": _key(), "psk": _key()},
                     headers={"accept-language": "en"})
        assert r.status_code == 400 and "verification code" in r.json()["detail"].lower(), r.text
        r = pub.post(f"/vpn/i/{token}", json_body={"code": res["code"], "public_key": _key(), "psk": _key()})
        assert r.status_code == 200 and r.json()["endpoint"] == "193.165.120.202:51821", r.text
        v = c.get(B).json()
        cl = v["clients"][0]
        assert cl["email"] == "jana@firma.cz" and cl["rotate_days"] == 180 and cl["rotate_at"] and v["mail_targets"] == ["posta"]
        # editing only the e-mail / rotation: no plan to the gateway
        r = c.patch(B + f"/clients/{cl['id']}", json_body={"rotate_days": None})
        assert r.status_code == 200 and "plan_id" not in r.json(), r.text
        assert c.patch(B + f"/clients/{cl['id']}", json_body={"rotate_days": 60}).status_code == 200
        # key rotation: the client is older than 60 days → an automatic invitation by e-mail, the code encrypted with the admin
        with operator_scope(db) as tx:
            tx.execute("UPDATE vpn_client SET created_at = now() - interval '61 days' WHERE id = %(i)s", {"i": cl["id"]})
        sent.clear()
        assert vpn.rotate_due(db, settings, box, smtp=lambda t, m: sent.append(m)) == 1
        assert vpn.rotate_due(db, settings, box, smtp=lambda t, m: sent.append(m)) == 0      # not twice
        v = c.get(B).json()
        inv_auto = next(i for i in v["invites"] if i["auto"])
        assert inv_auto["has_code"] and inv_auto["mailed_at"] and inv_auto["replaces"] == cl["id"]
        r = c.post(B + f"/invites/{inv_auto['id']}/code")
        assert r.status_code == 200 and len(r.json()["code"]) == 6 and r.json()["code"] not in sent[0].get_content()
        with operator_scope(db) as tx:
            kinds = {a["kind"] for a in vpnwatch.alerts(tx)}
            n = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action IN ('vpn.invite_mail', 'vpn.invite_code_show', 'vpn.port_test')")["n"]
        assert "vpn_rotate" in kinds and n == 4
        # send error → alert
        vpn.create_invite(db, settings, tid, sid, {**body, "person": "Petr"}, None, None, box,
                          smtp=lambda t, m: (_ for _ in ()).throw(RuntimeError("SMTP 535")))
        with operator_scope(db) as tx:
            assert any(a["kind"] == "vpn_mail" and "SMTP 535" in a["message"] for a in vpnwatch.alerts(tx))
        _ = dt
    finally:
        drop_db(name)


def test_history_export_and_dash_tile():
    from helpers import drop_db
    from test_flow import _login

    from mtcontroller import dash
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/vpn"
        with operator_scope(db) as tx:
            assert dash.vpn_tile(tx, sid) is None                     # without VPN no tile
        srv = _server(c, B)
        r = c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "Petr Dvořák", "device": "notebook",
                                              "public_key": _key(), "psk": _key()})
        cid = r.json()["id"]
        hexid = cid.replace("-", "")
        _store_wg(db, tid, gw, [{"comment": f"mtc-vpn {hexid}", "last-handshake": "40s", "current-endpoint-address": "89.24.1.2"}])
        with operator_scope(db) as tx:
            tx.execute("""INSERT INTO vpn_session (tenant_id, client_id, started_at, last_seen, endpoint, cc, asn, rx, tx, flag)
                          VALUES (%(t)s, %(c)s, now() - interval '2 hours', now() - interval '1 hour', '89.24.1.2', 'CZ', 'AS16019 Vodafone',
                                  1000, 2000, NULL),
                                 (%(t)s, %(c)s, now() - interval '40 days', now() - interval '40 days', '185.1.2.3', 'NL', NULL, 5, 5, 'new_country')""",
                       {"t": tid, "c": cid})
            t = dash.vpn_tile(tx, sid)
        assert t == {"connected": 1, "servers": [{"name": "Technici", "connected": 1, "clients": 1}], "suspect": 0, "expiring": 0}
        assert c.get(f"/api/admin/tenants/{tid}/sites/{sid}/dash").json()["vpn"]["connected"] == 1
        h = c.get(B + "/history").json()
        assert len(h["sessions"]) == 1 and h["sessions"][0]["cc"] == "CZ" and h["clients"][0]["id"] == cid
        old = c.get(B + "/history?from=2026-01-01&to=2026-03-01")
        assert old.status_code == 200 and old.json()["sessions"] == []
        assert c.get(B + "/history?from=2026-01-01&to=2026-12-31").status_code == 400   # over 92 days
        r = c.post(B + "/export", json_body={"kind": "both", "client_id": cid})
        assert r.status_code == 200, r.text
        ex = r.json()
        assert len(ex["sessions"]) == 1 and any(a["action"] == "vpn.client_add" for a in ex["audit"])
        with operator_scope(db) as tx:
            a = tx.fetchone("SELECT after FROM audit_log WHERE action = 'vpn.export'")["after"]
        assert a["kind"] == "both" and a["client"] == cid and a["rows"] == len(ex["sessions"]) + len(ex["audit"])
        assert c.post(B + "/export", json_body={"kind": "x"}).status_code == 400
    finally:
        drop_db(name)
