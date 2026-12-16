"""IPv6 on the WAN of a managed gateway (ipv6gw.py): settings, model, reconcile, bootstrap, API."""
from __future__ import annotations

import pytest

from mtcontroller import fwmatrix, gwcfg, ipv6gw, switchcfg
from test_gwcfg import _build, managed_inv


def _gw(v6, dhcp=None, mode="dhcp"):
    return {"device_id": "x", "wan": {"mode": mode, "vlan": None, **({"user": "u"} if mode == "pppoe" else {})},
            "dhcp": dhcp or {}, "ipv6": v6}


def _ascii(lines):
    from test_routeros import _balanced

    for ln in lines:
        ln.encode("ascii")
        assert _balanced(ln), ln


def test_validate():
    assert ipv6gw.validate(None) == {"mode": "off"}
    assert ipv6gw.validate({"mode": "pd", "request_address": 1}) == {"mode": "pd", "request_address": True}
    ok = ipv6gw.validate({"mode": "static", "prefix": "2a00:1028:9000::/56", "address": "2a00:1028:1::2/64",
                          "gateway": "fe80::1"})
    assert ok["prefix"] == "2a00:1028:9000::/56" and ok["gateway"] == "fe80::1"
    for bad in ({"mode": "nat66"},
                {"mode": "static", "prefix": "fd00::/56", "address": "2a00:1028:1::2/64", "gateway": "fe80::1"},
                {"mode": "static", "prefix": "2a00:1028:9000::/40", "address": "2a00:1028:1::2/64", "gateway": "fe80::1"},
                {"mode": "static", "prefix": "2a00:1028:9000::/56", "address": "2a00:1028:9000::2/64", "gateway": "fe80::1"},
                {"mode": "static", "prefix": "2a00:1028:9000::/56", "address": "2a00:1028:1::2/64", "gateway": "2a00:9::1"}):
        with pytest.raises(ipv6gw.Ipv6Error):
            ipv6gw.validate(bad)
    # via gwcfg.validate: kept when the form does not send IPv6; a network without IPv6
    v = gwcfg.validate({"wan": {"mode": "dhcp"}, "ipv6": {"mode": "pd"}, "dhcp": {"10": {"ipv6": False}}})
    assert v["ipv6"] == {"mode": "pd", "request_address": False} and v["dhcp"]["10"]["ipv6"] is False
    assert gwcfg.validate({"wan": {"mode": "dhcp"}}, v)["ipv6"]["mode"] == "pd"
    assert "ipv6" not in gwcfg.validate({"wan": {"mode": "dhcp"}})


def test_fw_v6_follows_zones():
    zones = {"WAN": ["ether1"], "MGMT": ["bridge"], "LAN": ["vlan10"], "GUEST": ["vlan20"]}
    pol = [{"src": "LAN", "dst": "WAN", "action": "accept", "exceptions": []},
           {"src": "GUEST", "dst": "WAN", "action": "accept", "exceptions": []},
           {"src": "MGMT", "dst": "LAN", "action": "accept", "exceptions": []}]
    L = fwmatrix.v6_lines(zones, pol)
    _ascii(L)
    comments = [ln.rsplit('comment="', 1)[1].rstrip('"') for ln in L]
    assert len(comments) == len(set(comments)), "komentáře musí být jedinečné"
    a = "\n".join(L)
    assert 'in-interface-list="LAN" out-interface-list="WAN" comment="mtc-fw: v6 LAN -> WAN"' in a
    assert "GUEST -> LAN" not in a and a.rstrip().endswith('comment="mtc-fw: v6 forward vychozi zakaz"')
    assert 'chain=input action=drop comment="mtc-fw: v6 input vychozi zakaz"' in a
    # router from internal zones only services (DNS, NTP), no management
    assert 'in-interface-list="GUEST" protocol=udp dst-port=53,67,123' in a and "8291" not in a
    # the bootstrap has the same set
    r = fwmatrix.render(zones, pol, ["10.99.0.0/24"])
    assert all(ln in r for ln in L)


def test_reconcile_pd_and_steady_state():
    m = _build(gw=_gw({"mode": "pd", "request_address": False}, {"20": {"ipv6": False}}))
    assert m["blockers"] == [], m["blockers"]
    v6 = m["gw"]["ipv6"]
    assert v6["client_if"] == "ether1" and {n["vid"] for n in v6["nets"]} and 20 not in {n["vid"] for n in v6["nets"]}
    inv = managed_inv(m)
    inv["ipsix_settings"] = [{"accept-router-advertisements": "yes-if-forwarding-disabled"}]
    inv["ipsix_nd"] = [{"interface": "all", "default": "true", "advertise-dns": "false"}]
    inv["ipsix_fw_filter"] = [{"chain": "input", "action": "accept", "protocol": "icmpv6", "comment": "mtc-fw: v6 ICMP"}]
    pairs, ch = ipv6gw.reconcile(inv, v6)
    _ascii([x for p in pairs for x in p])
    a = "\n".join(x for x, _r in pairs if x)
    assert ('/ipv6 dhcp-client add interface="ether1" request=prefix pool-name=mtc-v6 pool-prefix-length=64 '
            'add-default-route=yes use-peer-dns=no comment="mtc WAN v6" disabled=no') in a
    assert "/ipv6 settings set accept-router-advertisements=yes" in a
    assert '/ipv6 address add address=::1/64 from-pool=mtc-v6 interface="vlan10" advertise=yes comment="mtc v6 v10"' in a
    assert 'comment="mtc v6 v20"' not in a and "advertise-dns=yes" in a
    assert a.index('firewall filter remove [find comment~"^mtc-fw: v6"]') < a.index("dhcp-client add")
    rv = [r for _x, r in pairs if r]
    # revert restores the original IPv6 rule
    assert '/ipv6 firewall filter add chain=input action=accept protocol=icmpv6 comment="mtc-fw: v6 ICMP"' in rv
    # state after deployment
    done = dict(inv)
    done["ipsix_fw_filter"] = [{"comment": ln.rsplit('comment="', 1)[1].rstrip('"')} for ln in v6["fw"]]
    done["ipsix_dhcp_client"] = [{"interface": "ether1", "request": "prefix", "pool-name": "mtc-v6", "comment": "mtc WAN v6",
                                 "prefix": "2a00:1028:9000::/56, 1d", "status": "bound"}]
    done["ipsix_settings"] = [{"accept-router-advertisements": "yes"}]
    done["ipsix_nd"] = [{"interface": "all", "default": "true", "advertise-dns": "true"}]
    done["ipsix_addresses"] = [{"address": f"2a00:1028:9000:{n['vid']}::1/64", "interface": n["iface"], "from-pool": "mtc-v6",
                               "comment": f"mtc v6 v{n['vid']}"} for n in v6["nets"]]
    assert ipv6gw.reconcile(done, v6) == ([], [])
    st = ipv6gw.status(done, v6)
    assert st["prefix"] == "2a00:1028:9000::/56" and st["client"] == "bound" and st["nets"]["10"].startswith("2a00")
    # through the whole gateway reconcile
    r = switchcfg.reconcile(inv, m)
    assert "/ipv6 dhcp-client add" in r["apply"]
    # disabling: client and addresses gone, firewall stays
    off = {**v6, "mode": "off", "nets": []}
    pairs, _ch = ipv6gw.reconcile(done, off)
    a = "\n".join(x for x, _r in pairs if x)
    assert '/ipv6 dhcp-client remove [find comment="mtc WAN v6"]' in a and 'address remove [find comment="mtc v6 v10"]' in a
    assert "firewall" not in a


def test_static_pppoe_and_capacity():
    v = {"mode": "static", "prefix": "2a00:1028:9000::/56", "address": "2a00:1028:1::2/64", "gateway": "fe80::1"}
    m = _build(gw=_gw(v, mode="pppoe"))
    v6 = m["gw"]["ipv6"]
    assert v6["client_if"] == "pppoe-wan" and v6["capacity"] == 256
    inv = managed_inv(m)
    pairs, _ch = ipv6gw.reconcile(inv, v6)
    a = "\n".join(x for x, _r in pairs if x)
    _ascii(a.split("\n"))
    assert '/ipv6 route add dst-address=::/0 gateway="fe80::1%pppoe-wan" comment="mtc WAN v6"' in a
    assert "/ipv6 pool add name=mtc-v6 prefix=2a00:1028:9000::/56 prefix-length=64" in a and "accept-router" not in a
    # bootstrap
    cl = gwcfg.config_lines(m)
    assert any(ln.startswith("/ipv6 pool add name=mtc-v6") for ln in cl) and any("mtc v6 v10" in ln for ln in cl)
    # a /64 prefix is not enough for more networks
    m2 = _build(gw=_gw({**v, "prefix": "2a00:1028:9000::/64"}))
    assert any("jen 1 sítí /64" in b for b in m2["blockers"])
    # without IPv6 settings nothing is managed
    m3 = _build()
    assert m3["gw"]["ipv6"] is None and "/ipv6 dhcp-client" not in switchcfg.reconcile(managed_inv(m3), m3)["apply"]


def test_api_gateway_ipv6():
    from helpers import drop_db
    from test_flow import _login
    from test_vpn import _setup

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/devices/{gw}/gateway"
        g = c.get(B).json()
        assert g["ipv6"] == {"mode": "off"} and g["ipv6_managed"] is False
        body = {"wan": g["wan"], "dhcp": g["dhcp"], "ipv6": {"mode": "pd", "request_address": True}}
        body["wan"].pop("has_password", None)
        r = c.put(B, json_body=body)
        assert r.status_code == 200, r.text
        g = c.get(B).json()
        assert g["ipv6"] == {"mode": "pd", "request_address": True} and g["ipv6_managed"] is True
        bad = {**body, "ipv6": {"mode": "static", "prefix": "x"}}
        assert c.put(B, json_body=bad).status_code == 400
    finally:
        drop_db(name)
