"""IPAM (mockup 40, module addrplan): site subnets, addresses with origin, conflicts, reservations, plan and overlaps."""
from urllib.parse import quote

from helpers import drop_db
from test_flow import _login
from test_modules import _adopted, _env

from mtcontroller import addrplan, inventory, services
from mtcontroller.db import operator_scope, tenant_scope

A, B, C, D, E, F, G = ("02:00:00:00:00:%02X" % i for i in range(1, 8))
GW_INV = {
    "interfaces": [{"name": "vlan90", "type": "vlan"}, {"name": "vlan93", "type": "vlan"}, {"name": "ether1", "type": "ether"}],
    "vlans": [{"name": "vlan90", "vlan-id": "90", "comment": "LAN"}, {"name": "vlan93", "vlan-id": "93", "comment": "MNG"}],
    "addresses": [{"address": "10.20.90.1/24", "interface": "vlan90"}, {"address": "10.20.93.1/27", "interface": "vlan93"},
                  {"address": "193.165.120.202/29", "interface": "ether1"}],
    "if_list_members": [{"list": "WAN", "interface": "ether1"}],
    "dhcp_servers": [{"name": "dhcp-lan", "interface": "vlan90", "address-pool": "pool-lan"}],
    "ip_pools": [{"name": "pool-lan", "ranges": "10.20.90.100-10.20.90.199"}],
    "dhcp_leases": [
        {"server": "dhcp-lan", "address": "10.20.90.23", "mac-address": A, "active-mac-address": A, "dynamic": "false",
         "status": "bound", "host-name": "nas-zaloha"},
        {"server": "dhcp-lan", "address": "10.20.90.31", "mac-address": B, "dynamic": "false", "status": "waiting",
         "comment": "ctecka-vstup"},
        {"server": "dhcp-lan", "address": "10.20.90.118", "active-address": "10.20.90.118", "mac-address": C,
         "active-mac-address": C, "dynamic": "true", "status": "bound", "host-name": "iPhone"}],
    "arp": [{"address": "10.20.90.52", "mac-address": D, "interface": "vlan90", "complete": "true"},
            {"address": "10.20.90.142", "mac-address": E, "interface": "vlan90", "complete": "true"},
            {"address": "10.20.90.57", "mac-address": F, "interface": "vlan90", "complete": "true"}],
}


def test_site_view_addresses_and_evidence():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "G1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "S1", "10.200.1.2", "sw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": gw})
            # a second client on .57 (another MAC, seen now) → conflict; printer with a note
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, ip, hostname, device_id, device, port, last_seen)
                          VALUES (%(t)s, %(s)s, %(m)s, '10.20.90.57', 'ntb-host', %(d)s, 'sw', 'ether4', now())""",
                       {"t": tid, "s": sid, "m": G, "d": sw})
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, ip, hostname, device_id, device, port, last_seen)
                          VALUES (%(t)s, %(s)s, %(m)s, '10.20.90.57', 'tiskarna-hala', %(d)s, 'sw', 'ether7', now())""",
                       {"t": tid, "s": sid, "m": F, "d": sw})
            tx.execute("INSERT INTO client_note (tenant_id, mac, note) VALUES (%(t)s, %(m)s, 'Petr')", {"t": tid, "m": A})
        inventory.store(db, tid, gw, GW_INV, [])
        inventory.store(db, tid, sw, {"interfaces": [{"name": "vlan93", "type": "vlan"}], "vlans": [{"name": "vlan93", "vlan-id": "93"}],
                                      "addresses": [{"address": "10.20.93.5/27", "interface": "vlan93"}]}, [])
        with tenant_scope(db, tid) as tx:
            v = addrplan.site_view(tx, sid)
        subs = {s["cidr"]: s for s in v["subnets"]}
        assert list(subs) == ["10.20.90.0/24", "10.20.93.0/27", "193.165.120.200/29"]
        assert (subs["10.20.90.0/24"]["kind"], subs["10.20.90.0/24"]["name"], subs["10.20.90.0/24"]["vlan_id"]) == ("dhcp", "LAN", 90)
        assert subs["10.20.93.0/27"]["kind"] == "manual" and subs["10.20.93.0/27"]["router_id"] == gw   # the gateway takes precedence
        assert subs["193.165.120.200/29"]["kind"] == "wan"
        sel = v["selected"]
        assert sel["cidr"] == "10.20.90.0/24" and sel["gateway"] == "10.20.90.1" and sel["pool"] == ["10.20.90.100-10.20.90.199"]
        by = {r["ip"]: r for r in sel["addresses"]}
        assert by["10.20.90.1"]["kind"] == "infra"
        assert by["10.20.90.23"]["kind"] == "static" and by["10.20.90.23"]["note"] == "Petr" and by["10.20.90.23"]["name"] == "nas-zaloha"
        assert "stale" in by["10.20.90.31"]["warnings"]
        assert by["10.20.90.118"]["kind"] == "dynamic"
        assert by["10.20.90.52"]["kind"] == "manual" and not by["10.20.90.52"]["warnings"]
        assert "manual_in_pool" in by["10.20.90.142"]["warnings"]
        assert [(x["mac"], x["name"], x["where"]) for x in by["10.20.90.57"]["conflict"]] == [(F, "tiskarna-hala", "sw · ether7"), (G, "ntb-host", "sw · ether4")] and "conflict" in by["10.20.90.57"]["warnings"]
        assert sel["summary"]["conflicts"] == 1 and sel["summary"]["stale"] == 1 and sel["summary"]["manual_in_pool"] == 1
        assert sel["free"] == ["10.20.90.2", "10.20.90.3", "10.20.90.4"]
        assert len(sel["map"]["cells"]) == 254 and sel["map"]["cells"][56] == "conflict" and sel["map"]["cells"][99] == "pool"

        c = _login(app)
        S, T = f"/api/admin/tenants/{tid}/sites/{sid}", f"/api/admin/tenants/{tid}"
        assert c.get(S + "/ipam?cidr=10.20.93.0/27").json()["selected"]["addresses"][1]["ip"] == "10.20.93.5"
        assert c.get(S + "/ipam?cidr=nesmysl").status_code == 400
        # reservation: only inside a site subnet, no overlap, at most 256 addresses; audit
        r = c.post(S + "/ipam/reserve", json_body={"ip_from": "10.20.90.60", "ip_to": "10.20.90.62", "note": "nové tiskárny", "until": "2027-01-31"})
        assert r.status_code == 200, r.text
        rid = r.json()["id"]
        assert c.post(S + "/ipam/reserve", json_body={"ip_from": "10.20.90.62"}).status_code == 400
        assert c.post(S + "/ipam/reserve", json_body={"ip_from": "10.99.0.5"}).status_code == 400
        assert c.post(S + "/ipam/reserve", json_body={"ip_from": "10.20.90.70", "ip_to": "10.20.90.65"}).status_code == 400
        assert c.post(S + "/ipam/reserve", json_body={"ip_from": "10.20.90.70", "note": "x\x07"}).status_code == 400
        sel = c.get(S + "/ipam?cidr=10.20.90.0/24").json()["selected"]
        res = {r["ip"]: r for r in sel["addresses"] if r["kind"] == "reserved"}
        assert "10.20.90.61" in res and res["10.20.90.61"]["reserve"]["note"] == "nové tiskárny"
        assert "10.20.90.60" not in sel["free"]
        # a subnet only for records and the customer's plan
        r = c.post(S + "/ipam/subnets", json_body={"cidr": "10.20.96.0/27", "name": "Tiskárny", "vlan_id": 96})
        assert r.status_code == 200, r.text
        assert c.post(S + "/ipam/subnets", json_body={"cidr": "10.20.96.0/27"}).status_code == 400
        assert c.post(S + "/ipam/subnets", json_body={"cidr": "10.20.96.1/27"}).status_code == 400
        assert c.post(T + "/ipam/subnets", json_body={"cidr": "10.20.0.0/16", "name": "Plán"}).status_code == 200
        subs = {s["cidr"]: s for s in c.get(S + "/ipam").json()["subnets"]}
        assert subs["10.20.96.0/27"]["kind"] == "note" and subs["10.20.96.0/27"]["vlan_id"] == 96
        # a second site with the same subnet → overlap in the customer view
        s2 = services.create_site(db, tid, "Olomouc")["id"]
        g2 = _adopted(db, box, tid, s2, "G2", "10.200.1.3", "gw2")
        inventory.store(db, tid, g2, {"interfaces": [{"name": "br", "type": "bridge"}], "bridges": [{"name": "br"}],
                                      "addresses": [{"address": "10.20.90.129/25", "interface": "br"}]}, [])
        t = c.get(T + "/ipam").json()
        assert len(t["overlaps"]) == 1 and {t["overlaps"][0]["a"]["cidr"], t["overlaps"][0]["b"]["cidr"]} == {"10.20.90.0/24", "10.20.90.128/25"}
        plan = t["plans"][0]
        assert plan["cidr"] == "10.20.0.0/16" and set(plan["sites"]) == {"Praha", "Olomouc"} and plan["next"] == "10.20.0.0/24"
        sv = c.get(S + "/ipam").json()
        assert sv["overlaps"] == [{"cidr": "10.20.90.0/24", "name": "LAN",
                                   "other": {"site_id": str(s2), "site": "Olomouc", "cidr": "10.20.90.128/25", "name": "br"}}]
        lan = next(x for x in sv["subnets"] if x["cidr"] == "10.20.90.0/24")
        assert lan["used"] == 10 and lan["size"] == 254 and sv["pool_rule"] == {"enabled": True, "pct": 90}
        found = c.get(T + "/ipam?q=tiskarna").json()["results"]
        assert found and found[0]["ip"] == "10.20.90.57" and found[0]["site"] == "Praha"
        assert c.get(T + "/ipam?q=" + quote("tiskárny")).json()["results"][0]["src"] == "reserve"
        # deletion; a foreign customer cannot reach the record; audit of everything
        other = services.create_tenant(db, settings, "Jiná firma")
        assert c.request("DELETE", f"/api/admin/tenants/{other['id']}/ipam/reserve/{rid}").status_code == 404
        assert c.request("DELETE", f"{T}/ipam/reserve/{rid}").status_code == 200
        assert c.request("DELETE", f"{T}/ipam/reserve/{rid}").status_code == 404
        nid = next(s["note_id"] for s in c.get(S + "/ipam").json()["subnets"] if s["cidr"] == "10.20.96.0/27")
        assert c.request("DELETE", f"{T}/ipam/subnets/{nid}").status_code == 200
        with operator_scope(db) as tx:
            acts = {r["action"] for r in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'ipam.%%'")}
        assert acts == {"ipam.reserve_add", "ipam.reserve_del", "ipam.subnet_add", "ipam.subnet_del"}
    finally:
        drop_db(name)


def test_next_free():
    import ipaddress
    plan = ipaddress.ip_network("10.20.0.0/16")
    taken = [ipaddress.ip_network("10.20.0.0/24"), ipaddress.ip_network("10.20.1.0/25")]
    assert addrplan.next_free(plan, taken, 24) == "10.20.2.0/24"
    assert addrplan.next_free(plan, taken, 8) is None
