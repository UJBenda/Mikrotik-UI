"""WireGuard between sites (s2s.py): gateway reconcile, scripts, model, API, alerts."""
from __future__ import annotations

import base64
import copy
import hashlib
import os

from mtcontroller import intent, s2s, switchcfg
from test_gwcfg import _build, managed_inv

KEY_B = base64.b64encode(b"B" * 32).decode()


def _end(**kw):
    e = {"slug": "brno", "name": "Centrála ↔ Brno", "remote_site": "Brno", "zone": "S2S-BRNO", "mtu": 1420,
         "monitor": "fast", "probe_s": 1, "loss": 3, "back_s": 10, "local": ["10.10.0.0/24", "10.99.0.0/24"],
         "remote": ["10.30.0.0/16"], "ddns": False,
         "paths": [{"iface": "s2s-brno-a", "port": 51830, "address": "10.255.0.1/30", "peer_ip": "10.255.0.2",
                    "net": "10.255.0.0/30", "peer_key": None, "host": "gw-brno.firma.cz", "host_wanted": True,
                    "eport": 51830, "keepalive": 25, "distance": 1, "table": None, "wan": None},
                   {"iface": "s2s-brno-b", "port": 51831, "address": "10.255.0.5/30", "peer_ip": "10.255.0.6",
                    "net": "10.255.0.4/30", "peer_key": None, "host": "46.135.2.77", "host_wanted": True,
                    "eport": 51831, "keepalive": 25, "distance": 2, "table": "mtc-wan2s", "wan": "lte1"}]}
    e.update(kw)
    return e


def _ascii(pairs):
    from test_routeros import _balanced

    for a, r in pairs:
        for ln in (a, r):
            ln.encode("ascii")
            assert _balanced(ln), ln


def test_reconcile_new_link_without_keys():
    inv = {"fw_filter": [], "fw_nat": [], "fw_mangle": [], "wg": [], "wg_peers": [], "routes_static": []}
    pairs, ch = s2s.reconcile(inv, [_end()], set())
    _ascii(pairs)
    a = "\n".join(x for x, _r in pairs if x)
    assert '/interface wireguard add name="s2s-brno-a" listen-port=51830 mtu=1420 comment="mtc-s2s"' in a
    assert '/ip address add address=10.255.0.5/30 interface="s2s-brno-b" comment="mtc-s2s"' in a
    assert '/interface list member add list="S2S-BRNO" interface="s2s-brno-a"' in a
    assert 'dst-port=51831 comment="mtc-fw: s2s s2s-brno-b" place-before=[find comment="mtc-fw: input vychozi zakaz"]' in a
    # without the peer's key no peer – only a mention
    assert "peers add" not in a and any("čeká na klíč" in c for c in ch)
    # routes per path, blackhole safety net, lists, NAT before masquerade, MSS
    assert '/ip route add dst-address=10.30.0.0/16 gateway=10.255.0.2 distance=1 comment="mtc-s2s s2s-brno-a"' in a
    assert 'gateway=10.255.0.6 distance=2 comment="mtc-s2s s2s-brno-b"' in a and "check-gateway" not in a
    assert 'blackhole=yes distance=254 comment="mtc-s2s brno stop"' in a
    assert 'address-list add list="s2s-brno" address=10.30.0.0/16' in a
    assert 'list="s2s-local-brno" address=10.99.0.0/24' in a and 'list="s2s-all" address=10.30.0.0/16' in a
    assert ('nat add chain=srcnat action=accept src-address-list="s2s-local-brno" dst-address-list="s2s-brno" '
            'comment="mtc-s2s brno" place-before=0') in a
    assert 'out-interface-list="S2S-BRNO" passthrough=yes comment="mtc-s2s mss brno"' in a
    # scripts: address watching (DDNS) and fast path monitoring
    assert 'system script add name="mtc-s2s-watch"' in a and 'scheduler add name="mtc-s2s-watch" interval=30s' in a
    assert 'system script add name="mtc-s2s"' in a and 'scheduler add name="mtc-s2s" interval=1s' in a
    # revert of new routes: removed by comment
    rv = [r for _x, r in pairs if r]
    assert '/ip route remove [find comment="mtc-s2s s2s-brno-a"]' in rv


def test_reconcile_peer_and_steady_state():
    e = _end()
    for p in e["paths"]:
        p["peer_key"] = KEY_B
    e["paths"][1]["host"] = ""          # the second peer behind CGNAT – it only calls here
    e["paths"][1]["host_wanted"] = False
    inv = {"fw_filter": [], "fw_nat": [], "fw_mangle": [], "wg": [], "wg_peers": [], "routes_static": []}
    pairs, _ch = s2s.reconcile(inv, [e], set())
    a = "\n".join(x for x, _r in pairs if x)
    assert (f'peers add interface="s2s-brno-a" public-key="{KEY_B}" allowed-address=10.255.0.0/30,10.30.0.0/16 '
            'endpoint-address="gw-brno.firma.cz" endpoint-port=51830 persistent-keepalive=25s comment="mtc-s2s brno ') in a
    assert 'peers add interface="s2s-brno-b"' in a and "endpoint-address=\"\"" not in a
    # state after deployment: nothing more
    fp = {p["iface"]: f"mtc-s2s brno {s2s._peer_fp(p, ','.join([p['net']] + e['remote']))}" for p in e["paths"]}
    src_w = s2s.watch_script({"s2s-brno-a": "gw-brno.firma.cz"}, {})
    src_f = s2s.fail_script({"s2s-brno-a": "10.255.0.2", "s2s-brno-b": "10.255.0.6"},
                            {"s2s-brno-a": 3, "s2s-brno-b": 3}, {"s2s-brno-a": 10, "s2s-brno-b": 10})
    done = {
        "wg": [{"name": p["iface"], "listen-port": str(p["port"]), "mtu": "1420", "comment": "mtc-s2s"} for p in e["paths"]],
        "addresses": [{"address": p["address"], "interface": p["iface"]} for p in e["paths"]],
        "wg_peers": [{"interface": i, "public-key": KEY_B, "comment": c} for i, c in fp.items()],
        "routes_static": [{"dst-address": "10.30.0.0/16", "gateway": p["peer_ip"], "distance": str(p["distance"]),
                           "comment": f"mtc-s2s {p['iface']}"} for p in e["paths"]]
        + [{"dst-address": "10.30.0.0/16", "distance": "254", "comment": "mtc-s2s brno stop"}],
        "fw_addrlists": [{"list": "s2s-brno", "address": "10.30.0.0/16"}, {"list": "s2s-all", "address": "10.30.0.0/16"}]
        + [{"list": "s2s-local-brno", "address": n} for n in e["local"]],
        "fw_filter": [{"comment": f"mtc-fw: s2s {p['iface']}", "dst-port": str(p["port"])} for p in e["paths"]],
        "fw_nat": [{"comment": "mtc-s2s brno"}], "fw_mangle": [{"comment": "mtc-s2s mss brno"}],
        "scripts": [{"name": "mtc-s2s-watch", "comment": f"mtc-s2s v{hashlib.sha256((src_w + '30s').encode()).hexdigest()[:8]}"},
                    {"name": "mtc-s2s", "comment": f"mtc-s2s v{hashlib.sha256((src_f + '1s').encode()).hexdigest()[:8]}"}],
    }
    members = {("S2S-BRNO", p["iface"]) for p in e["paths"]}
    pairs, ch = s2s.reconcile(done, [e], members)
    assert pairs == [], pairs
    # standard monitoring: routes with check-gateway, the fast monitoring script removed
    e2 = copy.deepcopy(e)
    e2["monitor"] = "standard"
    pairs, _ch = s2s.reconcile(done, [e2], members)
    _ascii(pairs)
    a = "\n".join(x for x, _r in pairs if x)
    assert 'check-gateway=ping comment="mtc-s2s s2s-brno-a"' in a and 'script remove [find name="mtc-s2s"]' in a
    rv = [r for _x, r in pairs if r]
    # revert runs backwards: new routes out, then the original ones back
    i_rm = rv.index('/ip route remove [find comment="mtc-s2s s2s-brno-a"]')
    i_add = next(k for k, r in enumerate(rv) if r.startswith("/ip route add") and "s2s-brno-a" in r)
    assert i_add < i_rm
    # removed link: everything gone
    pairs, ch = s2s.reconcile(done, [], members)
    _ascii(pairs)
    a = "\n".join(x for x, _r in pairs if x)
    for s in ('wireguard remove [find name="s2s-brno-a"]', 'route remove [find comment="mtc-s2s brno stop"]',
              'nat remove [find comment="mtc-s2s brno"]', 'mangle remove [find comment="mtc-s2s mss brno"]',
              'address-list remove [find list="s2s-all"]', 'scheduler remove [find name="mtc-s2s-watch"]'):
        assert s in a, s


def test_scripts_ascii():
    from test_routeros import _balanced

    for s in (s2s.watch_script({"s2s-brno-a": "gw-brno.firma.cz", "s2s-brno-b": "46.135.2.77"}, {"s2s-brno-b": "mtc-wan2s"}),
              s2s.fail_script({"s2s-brno-a": "10.255.0.2"}, {"s2s-brno-a": 3}, {"s2s-brno-a": 0})):
        s.encode("ascii")
        assert _balanced(s), s


def test_gateway_model_zone_and_cloud():
    e = _end(ddns=True)
    m = _build(gw={"device_id": "x", "wan": {"mode": "dhcp", "vlan": None}, "dhcp": {}, "s2s": [e]})
    g = m["gw"]
    assert g["zones"]["S2S-BRNO"] == ["s2s-brno-a", "s2s-brno-b"] and g["s2s"][0]["slug"] == "brno"
    assert g["cells"]["LAN>S2S-BRNO"]["action"] == "accept" and g["cells"]["S2S-BRNO>LAN"]["action"] == "drop"
    inv = managed_inv(_build())
    inv["cloud"] = {"ddns-enabled": "false"}
    r = switchcfg.reconcile(inv, m)
    a = r["apply"]
    assert '/interface list add name="S2S-BRNO"' in a and "/ip cloud set ddns-enabled=yes" in a
    assert a.index('list add name="S2S-BRNO"') < a.index('member add list="S2S-BRNO"')
    # a model without links (None) leaves the links reconcile alone
    m0 = _build()
    assert m0["gw"]["s2s"] is None and "s2s" not in switchcfg.reconcile(inv, m0)["apply"]


def test_age_and_state():
    assert s2s._age_s("1m23s") == 83 and s2s._age_s("2d3h") == 183600 and s2s._age_s("") is None
    inv = {"wg_peers": [{"interface": "s2s-x-a", "last-handshake": "35s"}],
           "routes_static": [{"comment": "mtc-s2s s2s-x-a", "active": "true", "disabled": "false"}]}
    st = s2s.path_state(inv, "s2s-x-a")
    assert st["up"] and st["active"] and not st["off"]
    assert not s2s.path_state(inv, "s2s-x-b")["peer"]


def _site_b(db, box, tid):
    """Second site with a managed gateway and networks 10.30.x."""
    from test_modules import _adopted
    from test_vpn import _gw

    from mtcontroller import inventory, services
    from mtcontroller.db import operator_scope

    sb = str(services.create_site(db, tid, "Brno")["id"])
    raw = {"networks": [
        {"name": "Management", "vlan_id": 99, "purpose": "mgmt", "subnet": "10.39.0.0/24", "gateway": "10.39.0.1"},
        {"name": "Kancelář", "vlan_id": 10, "purpose": "lan", "subnet": "10.30.0.0/24"}]}
    it = intent.validate(raw)
    gb = _adopted(db, box, tid, sb, "GW2", "10.200.1.2", "GW-BRNO")
    with operator_scope(db) as tx:
        tx.execute("UPDATE device SET role = 'gateway', model = 'RB5009UG+S+', managed_at = now() WHERE id = %(d)s", {"d": gb})
        tx.execute("""INSERT INTO site_policy (tenant_id, site_id, module, data) VALUES (%(t)s, %(s)s, 'intent', %(i)s),
                      (%(t)s, %(s)s, 'gateway', %(g)s)""",
                   {"t": tid, "s": sb, "i": it,
                    "g": {"device_id": gb, "wan": {"mode": "dhcp", "port": "ether1", "vlan": None}, "dhcp": {}}})
    inventory.store(db, tid, gb, managed_inv(_build(gw=_gw(), it=it)), [])
    return sb, gb


def _script(db, pid):
    from mtcontroller.db import operator_scope

    with operator_scope(db) as tx:
        return tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": pid})["script"]


def test_api_link_both_gateways_and_alerts():
    from helpers import drop_db
    from test_flow import _login
    from test_vpn import _setup

    from mtcontroller import alerts, inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        sb, gb = _site_b(db, box, tid)
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/s2s"
        v = c.get(B).json()
        assert v["managed"] and v["links"] == [] and any(s["id"] == sb and s["managed"] for s in v["sites"])
        body = {"name": "Centrála – Brno", "site_b": sb, "monitor": "fast",
                "paths": [{"a": {"mode": "name", "host": "gw.firma.cz"}, "b": {"mode": "ip", "host": "89.24.1.9"}}]}
        for bad in ({**body, "paths": [{"a": {"mode": "none"}, "b": {"mode": "none"}}]},
                    {**body, "paths": [{"a": {"mode": "name", "host": "bad host"}, "b": {"mode": "ddns"}}]},
                    {**body, "site_b": sid}, {**body, "paths": []},
                    {**body, "paths": [{"a": {"mode": "ddns", "wan": "ether9"}, "b": {"mode": "ddns"}}]},
                    {**body, "paths": [{"a": {"mode": "ddns", "port": 8291}, "b": {"mode": "ddns"}}]}):
            assert c.post(B, json_body=bad).status_code == 400, bad
        r = c.post(B, json_body=body)
        assert r.status_code == 201, r.text
        link = r.json()
        assert link["slug"] == "centralab" and link["paths"][0]["net"] == "10.255.0.0/30"
        pa = (link["apply"][sid]["devices"][0] or {}).get("plan_id")
        pb = (link["apply"][sb]["devices"][0] or {}).get("plan_id")
        assert pa and pb, link["apply"]
        sa = _script(db, pa)
        assert 'wireguard add name="s2s-centralab-a" listen-port=51830' in sa and '"S2S-CENTRALAB"' in sa
        assert 'address=10.255.0.1/30' in sa and "dst-address=10.30.0.0/24 gateway=10.255.0.2" in sa
        assert 'address=10.255.0.2/30' in _script(db, pb)
        # both gateways report the interface with a public key → at the next reconcile a peer with the peer address
        for dev, key in ((gw, KEY_B), (gb, base64.b64encode(os.urandom(32)).decode())):
            with operator_scope(db) as tx:
                inv = inventory.load(tx, dev)
            inv["wg"] = [{"name": "s2s-centralab-a", "listen-port": "51830", "mtu": "1420", "public-key": key,
                          "comment": "mtc-s2s"}]
            inventory.store(db, tid, dev, inv, [])
        r = c.put(f"{B}/{link['id']}", json_body={**body, "keepalive": 0})
        assert r.status_code == 200, r.text
        pb2 = (r.json()["apply"][sb]["devices"][0] or {}).get("plan_id")
        sb2 = _script(db, pb2)
        assert f'public-key="{KEY_B}"' in sb2 and 'endpoint-address="gw.firma.cz" endpoint-port=51830' in sb2
        # the VPN server port must not collide with the link
        rv = c.post(f"/api/admin/tenants/{tid}/sites/{sid}/vpn/servers",
                    json_body={"name": "X", "port": 51830, "pool": "10.250.9.0/26", "endpoint": "gw.firma.cz"})
        assert rv.status_code == 400 and "spoj" in rv.json()["detail"]
        # link down: the peer on side A without a handshake → alert
        with operator_scope(db) as tx:
            inv = inventory.load(tx, gw)
        inv["wg_peers"] = [{"interface": "s2s-centralab-a", "public-key": "x", "comment": "mtc-s2s centralab x"}]
        inventory.store(db, tid, gw, inv, [])
        with operator_scope(db) as tx:
            al = [a for a in alerts.conditions(tx) if a.kind == "s2s_down"]
        assert al and al[0].subject == link["id"]
        v = c.get(f"/api/admin/tenants/{tid}/sites/{sb}/s2s").json()
        assert v["links"][0]["me"] == "b" and v["links"][0]["status"] == "down"
        # deletion only from a site of the link; audit
        assert c.delete(f"{B}/{link['id']}").status_code == 200
        with operator_scope(db) as tx:
            n = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action LIKE 's2s.%%'")["n"]
        assert n == 3
    finally:
        drop_db(name)
