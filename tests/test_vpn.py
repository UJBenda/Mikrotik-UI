"""VPN pro klienty (WireGuard): model brány, sladění, výjimky podle seznamů adres, klienti a PSK."""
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
    # výchozí: VPN do internetu ano, do vnitřních sítí ne (jen přes matici)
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
    assert '"mtc-fw: VPN-TECH -> VPN-TECH"' not in a          # klienti na sebe nevidí
    assert a.index("wireguard add") < a.index("member add list=\"VPN-TECH\"")
    assert any("VPN server Technici" in c for c in r["changes"])
    # brána po nasazení: nic dalšího
    inv = managed_inv(m)
    inv["wg"] = [{"name": "wg-tech", "listen-port": "51821", "mtu": "1420", "comment": "mtc-vpn"}]
    inv["addresses"].append({"address": "10.250.5.1/26", "interface": "wg-tech"})
    inv["fw_filter"].insert(0, {"chain": "input", "action": "accept", "dst-port": "51821", "comment": "mtc-fw: wireguard wg-tech"})
    inv["fw_mangle"] = [{"comment": "mtc-fw: mss wg-tech"}]
    r = switchcfg.reconcile(inv, m)
    assert "wg-tech" not in r["apply"] and "VPN" not in r["apply"], r["apply"]
    # změna portu
    m2 = _build(inv, gw=_gw([{**SRV, "port": 51900}]))
    a2 = switchcfg.reconcile(inv, m2)["apply"]
    assert 'wireguard set [find name="wg-tech"] listen-port=51900' in a2 and "dst-port=51900" in a2
    # zrušený server: klienti, seznamy, pravidla, rozhraní pryč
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
    """Řízená brána s firewallem brány (stav po převzetí) přes DB."""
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
        # druhý server se stejným portem nejde
        assert c.post(B + "/servers", json_body={**bad, "name": "Jiný", "pool": "10.250.6.0/26"}).status_code == 400
        # klient: klíče z „prohlížeče“, PSK jen šifrovaně, ve skriptu token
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
        # doručení na bránu: PSK dosazený až teď
        with operator_scope(db) as tx:
            body = vpn.fill_secrets(tx, box, p["script"])
            rv = vpn.fill_secrets(tx, box, p["revert_script"])
        assert f'preshared-key="{psk}"' in body and "__MTC_WGPSK_" not in body and rv == p["revert_script"]
        body.encode("ascii")
        # doručení: první je plán serveru (sladění brány), pak klient – po potvrzení prvního
        assert 'name="wg-technici"' in _device_post(app, "/api/checkin", "key-GW1", {"sstp": "up"}).text
        # stejný klíč dvakrát nejde; špatný klíč nejde
        assert c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "X", "public_key": pub, "psk": _key()}).status_code == 400
        assert c.post(B + "/clients", json_body={"server_id": srv["id"], "person": "X", "public_key": "abc", "psk": _key()}).status_code == 400
        # výjimka v matici pro klienta → klient má v konfiguraci i cíl výjimky; starší klient je „zastaralý“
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
        # zrušení všech zařízení člověka jedním plánem; návrat je vrátí (s PSK tokenem)
        r = c.post(B + "/revoke", json_body={"ids": [cl["id"]]})
        assert r.status_code == 200 and r.json()["revoked"] == 1, r.text
        with operator_scope(db) as tx:
            p = tx.fetchone("SELECT script, revert_script FROM config_plan WHERE id = %(i)s", {"i": r.json()["plan_id"]})
            a = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action IN ('vpn.client_add', 'vpn.client_revoke', 'vpn.server_save')")
        assert 'peers remove [find comment="mtc-vpn ' in p["script"] and "__MTC_WGPSK_" in p["revert_script"] and a["n"] == 4
        assert c.post(B + "/revoke", json_body={"ids": [cl["id"]]}).status_code == 404
        # server s klienty nejde zrušit
        assert c.delete(B + f"/servers/{srv['id']}").status_code == 400
    finally:
        drop_db(name)


def _plan(db, pid):
    from mtcontroller.db import operator_scope

    with operator_scope(db) as tx:
        return tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": pid})["script"]
