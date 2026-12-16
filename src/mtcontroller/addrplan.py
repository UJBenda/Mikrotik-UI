"""Address records – site and customer IPAM (mockup 40): who has which address, what is free and where it clashes.

Composes what the controller already knows from device inventories (interface addresses = subnets and
infrastructure, DHCP servers, pools and leases, ARP) and from the client table (where and when last seen), with
records in the controller: subnets only for records, the customer's plan (supernet, site_id NULL) and reserved
addresses. Nothing is written to devices from here – a DHCP reservation goes through the lease editor (leases.plan
with revert).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from typing import Any

from . import dhcpguard, inventory, leases, oui
from .db import Tx
from .services import NotFound, ServiceError, audit

MAP_MIN_PREFIX = 22      # address map only up to /22 (1022 addresses)
STALE_DAYS = 90          # a reservation we have not seen for so long → suggest releasing it
FREE_DAYS = 30           # free address = nobody has had it for this long
SECTIONS = ["addresses", "interfaces", "vlans", "bridges", "bridge_vlans", "dhcp_servers", "dhcp_relays", "ip_pools",
            "dhcp_leases", "arp", "dhcp_usage", "dhcp_client", "if_list_members"]
# order when we know about one address from several sources: infrastructure > reservation > dynamic lease > manual (ARP only)
PRIO = {"infra": 0, "static": 1, "dynamic": 2, "manual": 3, "reserved": 4}


def _rows(inv: dict, key: str) -> list[dict]:
    return leases._rows(inv, key)


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _v4(v: Any) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(v).split("/")[0])
    except ValueError:
        return None


def _net(v: Any) -> ipaddress.IPv4Network:
    try:
        n = ipaddress.ip_network(str(v), strict=False)
    except ValueError as e:
        raise ServiceError("neplatná podsíť (čekám např. 10.20.90.0/24)") from e
    if n.version != 4:
        raise ServiceError("IPAM zatím jen pro IPv4")
    return n


def _site_devices(tx: Tx, site_id: Any, sections: list[str] | None = None) -> tuple[list[dict], dict[str, dict]]:
    devs = tx.fetchall(
        """SELECT id, identity, serial, role::text AS role FROM device
           WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY created_at""", {"s": str(site_id)})
    return devs, {str(d["id"]): inventory.load(tx, d["id"], sections or SECTIONS) for d in devs}


def _label(d: dict) -> str:
    return str(d.get("identity") or d.get("serial") or d.get("id"))


def subnets_of(devs: list[dict], invs: dict[str, dict], notes: list[dict]) -> list[dict]:
    """Site subnets: internal networks from interface addresses (dhcpguard), gateway WAN blocks and record-only subnets."""
    out: dict[str, dict] = {}
    role = {str(d["id"]): d["role"] for d in devs}
    for n in dhcpguard.site_networks(devs, invs)["networks"]:
        mode = (n.get("dhcp") or {}).get("mode")
        kind = "dhcp" if mode == "server" else "relay" if mode == "relay" else "manual"
        cur = out.get(n["subnet"])
        # the same subnet on several devices (management on a switch): the one with a DHCP server wins, then the gateway
        rank = (0 if kind == "dhcp" else 1, 0 if role.get(n["router_id"]) == "gateway" else 1)
        if cur and cur["_rank"] <= rank:
            continue
        out[n["subnet"]] = {"cidr": n["subnet"], "name": n.get("comment") or n["name"], "vlan_id": n.get("vlan_id"),
                            "kind": kind, "router_id": n["router_id"], "router": n["router"], "gateway": n["gateway"],
                            "dhcp": n.get("dhcp"), "note_id": None, "note": "", "_rank": rank}
    for d in devs:
        inv = invs.get(str(d["id"]), {})
        wan = dhcpguard._wan_ifaces(inv)
        for a in _rows(inv, "addresses"):
            iface = str(a.get("interface") or "")
            if iface not in wan or _true(a.get("disabled")):
                continue
            try:
                ipi = ipaddress.ip_interface(str(a.get("address")))
            except ValueError:
                continue
            if ipi.version != 4 or str(ipi.network) in out:
                continue
            out[str(ipi.network)] = {"cidr": str(ipi.network), "name": iface + (f" · {a.get('comment')}" if a.get("comment") else ""),
                                     "vlan_id": None, "kind": "wan", "router_id": str(d["id"]), "router": _label(d),
                                     "gateway": str(ipi.ip), "dhcp": None, "note_id": None, "note": "", "_rank": (2, 2)}
    for r in notes:
        c = str(r["cidr"])
        if c in out:
            out[c]["note_id"], out[c]["note"] = str(r["id"]), r["note"] or ""
            out[c]["name"] = r["name"] or out[c]["name"]
            continue
        out[c] = {"cidr": c, "name": r["name"] or "", "vlan_id": r["vlan_id"], "kind": "note", "router_id": None,
                  "router": None, "gateway": None, "dhcp": None, "note_id": str(r["id"]), "note": r["note"] or "", "_rank": (3, 3)}
    for v in out.values():
        v.pop("_rank", None)
    order = {"dhcp": 0, "relay": 0, "manual": 0, "note": 1, "wan": 2}
    return sorted(out.values(), key=lambda s: (order[s["kind"]], s["vlan_id"] if s["vlan_id"] is not None else 1 << 20,
                                                int(_net(s["cidr"]).network_address)))


def _pools(net: ipaddress.IPv4Network, invs: dict[str, dict]) -> tuple[list[tuple[int, int]], list[dict]]:
    """DHCP pool ranges and the servers serving the subnet."""
    ranges: list[tuple[int, int]] = []
    servers = []
    for did, inv in invs.items():
        for srv in _rows(inv, "dhcp_servers"):
            if _true(srv.get("disabled")):
                continue
            addr, rg = leases.server_network(inv, srv)
            if addr and addr.network == net:
                ranges += rg
                servers.append({"device_id": did, "server": str(srv.get("name"))})
    return ranges, servers


def _in(n: int, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= n <= b for a, b in ranges)


def addresses(tx: Tx, site_id: Any, net: ipaddress.IPv4Network, devs: list[dict], invs: dict[str, dict]) -> dict:
    """Addresses of one subnet: where we know them from, who has them (MAC, name, where), conflicts, map and free addresses."""
    names = {str(d["id"]): _label(d) for d in devs}
    rows: dict[int, dict] = {}

    def row(n: int, kind: str) -> dict:
        r = rows.get(n)
        if r is None:
            r = rows[n] = {"ip": str(ipaddress.IPv4Address(n)), "kind": kind, "macs": [], "active": set(), "name": None,
                           "where": None, "seen": None, "note": "", "server": None, "lease_status": None,
                           "reserve": None, "warnings": []}
        elif PRIO[kind] < PRIO[r["kind"]]:
            r["kind"] = kind
        return r

    def add_mac(r: dict, mac: str, active: bool) -> None:
        if mac and mac not in r["macs"]:
            r["macs"].append(mac)
        if mac and active:
            r["active"].add(mac)

    for did, inv in invs.items():
        for a in _rows(inv, "addresses"):
            ip = _v4(a.get("address"))
            if ip and ip in net and not _true(a.get("disabled")):
                r = row(int(ip), "infra")
                r["name"] = r["name"] or f"{names.get(did, '?')} · {a.get('interface')}"
                r["where"] = r["where"] or {"device_id": did, "device": names.get(did), "port": a.get("interface")}
        for le in _rows(inv, "dhcp_leases"):
            ip = _v4(le.get("active-address") or le.get("address"))
            if not ip or ip not in net:
                continue
            static = not _true(le.get("dynamic"))
            r = row(int(ip), "static" if static else "dynamic")
            mac = leases.norm_mac(le.get("active-mac-address") or le.get("mac-address"))
            add_mac(r, mac, str(le.get("status")) == "bound")
            r["name"] = r["name"] or le.get("host-name") or le.get("comment") or None
            r["server"] = r["server"] or {"device_id": did, "server": str(le.get("server"))}
            if static:
                r["lease_status"] = str(le.get("status") or "")
        for a in _rows(inv, "arp"):
            ip = _v4(a.get("address"))
            if not ip or ip not in net or (a.get("complete") is not None and not _true(a.get("complete"))):
                continue
            mac = leases.norm_mac(a.get("mac-address"))
            if not mac:
                continue
            if int(ip) in rows and rows[int(ip)]["kind"] == "infra" and not rows[int(ip)]["macs"]:
                continue                                    # the device's own address in the ARP of a neighbouring router
            add_mac(row(int(ip), "manual"), mac, True)

    clients = tx.fetchall(
        """SELECT mac, ip, hostname, device_id, device, port, ssid, last_seen FROM client
           WHERE site_id = %(s)s AND ip ~ '^[0-9]{1,3}(\\.[0-9]{1,3}){3}$' AND ip::inet <<= %(n)s::cidr""",
        {"s": str(site_id), "n": str(net)})
    by_mac = {c["mac"]: c for c in tx.fetchall(
        "SELECT mac, hostname, device_id, device, port, ssid, last_seen FROM client WHERE site_id = %(s)s", {"s": str(site_id)})}
    now = dt.datetime.now(dt.timezone.utc)
    recent: dict[int, dt.datetime] = {}
    for c in clients:
        ip = _v4(c["ip"])
        if not ip:
            continue
        n = int(ip)
        if c["last_seen"] and (n not in recent or c["last_seen"] > recent[n]):
            recent[n] = c["last_seen"]
        fresh = c["last_seen"] and now - c["last_seen"] < dt.timedelta(hours=1)
        if fresh:
            add_mac(row(n, "manual"), c["mac"], True)
    notes = {r["mac"]: r["note"] for r in tx.fetchall("SELECT mac, note FROM client_note WHERE note <> ''")}
    reserves = tx.fetchall(
        """SELECT id, host(ip_from) AS ip_from, host(ip_to) AS ip_to, note, until, created_at FROM ipam_reserve
           WHERE site_id = %(s)s AND ip_to >= %(a)s::inet AND ip_from <= %(b)s::inet ORDER BY ip_from""",
        {"s": str(site_id), "a": str(net.network_address), "b": str(net.broadcast_address)})
    for rv in reserves:
        a, b = int(ipaddress.IPv4Address(rv["ip_from"])), int(ipaddress.IPv4Address(rv["ip_to"]))
        for n in range(max(a, int(net.network_address)), min(b, int(net.broadcast_address)) + 1):
            r = row(n, "reserved")
            r["reserve"] = {"id": str(rv["id"]), "from": rv["ip_from"], "to": rv["ip_to"], "note": rv["note"],
                            "until": rv["until"].isoformat() if rv["until"] else None}

    ranges, servers = _pools(net, invs)
    gateway = next((r["ip"] for r in rows.values() if r["kind"] == "infra"), None)
    conflicts = 0
    for n, r in rows.items():
        mac = r["macs"][0] if r["macs"] else None
        c = by_mac.get(mac) if mac else None
        if c:
            r["name"] = r["name"] or c["hostname"]
            if r["where"] is None and c["device"]:
                r["where"] = {"device_id": str(c["device_id"]) if c["device_id"] else None, "device": c["device"],
                              "port": c["port"], "ssid": c["ssid"]}
            r["seen"] = c["last_seen"]
        if n in recent and (r["seen"] is None or recent[n] > r["seen"]):
            r["seen"] = recent[n]
        r["note"] = notes.get(mac, "") if mac else ""
        r["vendor"] = oui.vendor(mac) if mac else None
        r["random"] = r["vendor"] == oui.RANDOM
        if len(r["active"]) > 1:
            r["conflict"] = [{"mac": m, "name": (by_mac.get(m) or {}).get("hostname"),
                              "where": " · ".join(str(x) for x in ((by_mac.get(m) or {}).get("device"), (by_mac.get(m) or {}).get("port")
                                                                   or (by_mac.get(m) or {}).get("ssid")) if x) or None,
                              "seen": (by_mac.get(m) or {}).get("last_seen")} for m in sorted(r["active"])]
            r["warnings"].append("conflict")
            conflicts += 1
        else:
            r["conflict"] = None
        if r["kind"] == "manual" and _in(n, ranges):
            r["warnings"].append("manual_in_pool")
        if r["kind"] == "static" and r["lease_status"] != "bound" and (
                r["seen"] is None or now - r["seen"] > dt.timedelta(days=STALE_DAYS)):
            r["warnings"].append("stale")
        if r["reserve"] and r["kind"] != "reserved":
            r["warnings"].append("reserved_used")
        r.pop("active")
    items = [rows[n] for n in sorted(rows)]
    hosts = list(net.hosts()) if net.prefixlen < 31 else list(net)
    host_set = {int(h) for h in hosts}
    used = sum(1 for n in rows if n in host_set)
    pool_size = sum(b - a + 1 for a, b in ranges)
    out = {
        "cidr": str(net), "gateway": gateway, "size": len(hosts), "used": used,
        "pct": round(used * 100 / len(hosts)) if hosts else 0,
        "pool": [f"{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}" for a, b in ranges], "servers": servers,
        "pool_size": pool_size, "pool_used": sum(1 for n in rows if _in(n, ranges)),
        "addresses": items,
        "summary": {k: sum(1 for r in items if r["kind"] == k) for k in PRIO} | {
            "conflicts": conflicts,
            "manual_in_pool": sum(1 for r in items if "manual_in_pool" in r["warnings"]),
            "stale": sum(1 for r in items if "stale" in r["warnings"])},
        "free": free_ips(net, rows, ranges, recent, now, 3),
        "map": None,
    }
    if net.prefixlen >= MAP_MIN_PREFIX:
        cells = []
        for h in hosts:
            n = int(h)
            r = rows.get(n)
            if r:
                cells.append("conflict" if r["conflict"] else r["kind"])
            else:
                cells.append("pool" if _in(n, ranges) else "free")
        out["map"] = {"first": str(hosts[0]) if hosts else None, "cells": cells}
    return out


def free_ips(net: ipaddress.IPv4Network, rows: dict[int, dict], ranges: list[tuple[int, int]],
             recent: dict[int, dt.datetime], now: dt.datetime, n: int, in_pool: bool = False) -> list[str]:
    """Free addresses: nobody has them, they are not reserved, nobody had them for FREE_DAYS days and (without in_pool) they lie outside the pool."""
    out = []
    for h in (net.hosts() if net.prefixlen < 31 else []):
        k = int(h)
        if k in rows or (not in_pool and _in(k, ranges)):
            continue
        if k in recent and now - recent[k] < dt.timedelta(days=FREE_DAYS):
            continue
        out.append(str(h))
        if len(out) >= n:
            break
    return out


def site_view(tx: Tx, site_id: Any, cidr: str | None = None) -> dict:
    """Site subnets with usage; with cidr also the addresses of one subnet (without cidr the first subnet with the list)."""
    from . import flowwatch

    site = tx.fetchone("SELECT flow_watch FROM site WHERE id = %(s)s", {"s": str(site_id)})
    if not site:
        raise NotFound("lokalita neexistuje")
    rule = flowwatch.settings(site["flow_watch"])
    devs, invs = _site_devices(tx, site_id)
    notes = tx.fetchall("SELECT id, cidr::text AS cidr, name, vlan_id, note FROM ipam_subnet WHERE site_id = %(s)s",
                        {"s": str(site_id)})
    subs = subnets_of(devs, invs, notes)
    # occupancy of all subnets at once: addresses we know from interfaces, leases, ARP, clients and reservations
    known: set[int] = set()
    for inv in invs.values():
        for key, f in (("addresses", "address"), ("dhcp_leases", "address"), ("arp", "address")):
            for r in _rows(inv, key):
                ip = _v4(r.get("active-address") or r.get(f))
                if ip:
                    known.add(int(ip))
    for c in tx.fetchall("""SELECT ip FROM client WHERE site_id = %(s)s AND ip IS NOT NULL
                            AND last_seen > now() - make_interval(days => %(d)s)""", {"s": str(site_id), "d": FREE_DAYS}):
        ip = _v4(c["ip"])
        if ip:
            known.add(int(ip))
    for r in tx.fetchall("SELECT host(ip_from) AS a, host(ip_to) AS b FROM ipam_reserve WHERE site_id = %(s)s", {"s": str(site_id)}):
        known.update(range(int(ipaddress.IPv4Address(r["a"])), int(ipaddress.IPv4Address(r["b"])) + 1))
    for s in subs:
        net = _net(s["cidr"])
        lo, hi = (int(net.network_address) + 1, int(net.broadcast_address) - 1) if net.prefixlen < 31 else \
            (int(net.network_address), int(net.broadcast_address))
        hosts = hi - lo + 1
        d = s.get("dhcp") or {}
        s["size"] = hosts
        s["used"] = sum(1 for n in known if lo <= n <= hi)
        s["pct"] = round(s["used"] * 100 / hosts) if hosts else 0
        s["pool_pct"] = round(d["used"] * 100 / d["size"]) if d.get("size") and d.get("used") is not None else None
    # overlap with subnets of the customer's other sites (matters once the sites are joined by VPN)
    mine = [s for s in subs if s["kind"] != "wan"]
    overlaps = []
    for o in _tenant_subnets(tx, exclude=site_id):
        if o["kind"] == "wan":
            continue
        on = _net(o["cidr"])
        for m in mine:
            if on.overlaps(_net(m["cidr"])):
                overlaps.append({"cidr": m["cidr"], "name": m["name"], "other": {k: o[k] for k in ("site_id", "site", "cidr", "name")}})
    sel = None
    if cidr:
        net = _net(cidr)
        sel = addresses(tx, site_id, net, devs, invs)
    else:
        first = next((s for s in subs if s["kind"] not in ("wan",)), subs[0] if subs else None)
        if first:
            sel = addresses(tx, site_id, _net(first["cidr"]), devs, invs)
    return {"subnets": subs, "selected": sel, "overlaps": overlaps,
            "pool_rule": {"enabled": rule["pool_full"], "pct": rule["pool_full_pct"]}}


def _tenant_subnets(tx: Tx, exclude: Any = None) -> list[dict]:
    """Subnets of all the customer's sites (without addresses – only from interface addresses and records)."""
    notes = tx.fetchall("SELECT id, site_id, cidr::text AS cidr, name, vlan_id, note FROM ipam_subnet WHERE site_id IS NOT NULL")
    out: list[dict] = []
    for s in tx.fetchall("SELECT id, name FROM site ORDER BY name"):
        if exclude is not None and str(s["id"]) == str(exclude):
            continue
        devs, invs = _site_devices(tx, s["id"], ["addresses", "interfaces", "vlans", "bridges", "bridge_vlans",
                                                 "dhcp_servers", "dhcp_relays", "dhcp_usage", "dhcp_client", "if_list_members"])
        for x in subnets_of(devs, invs, [n for n in notes if n["site_id"] == s["id"]]):
            d = x.get("dhcp") or {}
            x["pool_pct"] = round(d["used"] * 100 / d["size"]) if d.get("size") and d.get("used") is not None else None
            out.append({**x, "site_id": str(s["id"]), "site": s["name"]})
    return out


def tenant_view(tx: Tx) -> dict:
    """Subnets of all the customer's sites, the plan (supernets) and overlaps between sites."""
    notes = tx.fetchall("SELECT id, site_id, cidr::text AS cidr, name, vlan_id, note FROM ipam_subnet ORDER BY cidr")
    all_subs = _tenant_subnets(tx)
    overlaps = []
    inner = [x for x in all_subs if x["kind"] != "wan"]
    for i, a in enumerate(inner):
        na = _net(a["cidr"])
        for b in inner[i + 1:]:
            if a["site_id"] != b["site_id"] and na.overlaps(_net(b["cidr"])):
                overlaps.append({"a": {k: a[k] for k in ("site_id", "site", "cidr", "name")},
                                 "b": {k: b[k] for k in ("site_id", "site", "cidr", "name")}})
    plans = []
    for p in (n for n in notes if n["site_id"] is None):
        pn = _net(p["cidr"])
        members = [x for x in inner if _net(x["cidr"]).subnet_of(pn)]
        merged = list(ipaddress.collapse_addresses(_net(x["cidr"]) for x in members))
        used = sum(m.num_addresses for m in merged)
        plans.append({"id": str(p["id"]), "cidr": p["cidr"], "name": p["name"], "note": p["note"],
                      "used_pct": round(used * 100 / pn.num_addresses, 1),
                      "sites": sorted({x["site"] for x in members}),
                      "blocks": [{"cidr": x["cidr"], "site_id": x["site_id"], "site": x["site"]} for x in members],
                      "next": next_free(pn, merged, 24)})
    return {"subnets": all_subs, "overlaps": overlaps, "plans": plans}


def next_free(plan: ipaddress.IPv4Network, taken: list[ipaddress.IPv4Network], prefix: int) -> str | None:
    """The first free block of the given size in the customer's plan (subnet suggestion for a new site or VLAN)."""
    if prefix < plan.prefixlen:
        return None
    for cand in plan.subnets(new_prefix=prefix):
        if not any(cand.overlaps(t) for t in taken):
            return str(cand)
    return None


def search(tx: Tx, q: str) -> list[dict]:
    """Searching an IP, MAC or name across the customer's sites (clients, reserved addresses, notes)."""
    q = (q or "").strip()[:60]
    if len(q) < 2:
        return []
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    rows = tx.fetchall(
        """SELECT 'client' AS src, c.site_id, s.name AS site, c.ip, c.mac, c.hostname AS name,
                  c.device, c.port, c.last_seen AS seen
           FROM client c JOIN site s ON s.id = c.site_id
           WHERE c.ip LIKE %(l)s OR c.mac ILIKE %(l)s OR c.hostname ILIKE %(l)s
              OR c.mac IN (SELECT mac FROM client_note WHERE note ILIKE %(l)s)
           ORDER BY c.last_seen DESC NULLS LAST LIMIT 40""", {"l": like})
    rows += tx.fetchall(
        """SELECT 'reserve' AS src, r.site_id, s.name AS site, host(r.ip_from) AS ip, NULL AS mac, r.note AS name,
                  NULL AS device, NULL AS port, NULL::timestamptz AS seen
           FROM ipam_reserve r JOIN site s ON s.id = r.site_id
           WHERE r.note ILIKE %(l)s OR host(r.ip_from) LIKE %(l)s ORDER BY r.ip_from LIMIT 20""", {"l": like})
    return [dict(r, site_id=str(r["site_id"])) for r in rows]


# --- records: reserved addresses and subnets ----------------------------------------------------------

def _clean_note(v: Any, n: int = 200) -> str:
    s = str(v or "").strip()
    if len(s) > n or any(ord(c) < 32 for c in s):
        raise ServiceError(f"poznámka: nejvýš {n} znaků bez řídicích znaků")
    return s


def add_reserve(tx: Tx, tenant_id: Any, site_id: Any, data: dict, user_id: Any, ip: str | None) -> dict:
    a, b = _v4(data.get("ip_from")), _v4(data.get("ip_to") or data.get("ip_from"))
    if not a or not b or "/" in str(data.get("ip_from")) or "/" in str(data.get("ip_to") or ""):
        raise ServiceError("čekám IPv4 adresu (od, volitelně do)")
    if int(b) < int(a) or int(b) - int(a) >= 256:
        raise ServiceError("rozsah musí jít od nižší adresy a mít nejvýš 256 adres")
    until = data.get("until")
    if until:
        try:
            until = dt.date.fromisoformat(str(until))
        except ValueError as e:
            raise ServiceError("platnost: datum RRRR-MM-DD") from e
    if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
        raise NotFound("lokalita neexistuje")
    devs, invs = _site_devices(tx, site_id)
    notes = tx.fetchall("SELECT id, cidr::text AS cidr, name, vlan_id, note FROM ipam_subnet WHERE site_id = %(s)s", {"s": str(site_id)})
    nets = [_net(s["cidr"]) for s in subnets_of(devs, invs, notes)]
    if not any(a in n and b in n for n in nets):
        raise ServiceError("rozsah neleží celý v jedné podsíti lokality (přidej ji případně jako podsíť jen pro evidenci)")
    clash = tx.fetchone(
        """SELECT host(ip_from) AS f, host(ip_to) AS t FROM ipam_reserve
           WHERE site_id = %(s)s AND ip_to >= %(a)s::inet AND ip_from <= %(b)s::inet LIMIT 1""",
        {"s": str(site_id), "a": str(a), "b": str(b)})
    if clash:
        raise ServiceError(f"překrývá se s vyhrazením {clash['f']}–{clash['t']}")
    note = _clean_note(data.get("note"))
    r = tx.fetchone(
        """INSERT INTO ipam_reserve (tenant_id, site_id, ip_from, ip_to, note, until, created_by)
           VALUES (%(t)s, %(s)s, %(a)s::inet, %(b)s::inet, %(n)s, %(u)s, %(by)s) RETURNING id""",
        {"t": str(tenant_id), "s": str(site_id), "a": str(a), "b": str(b), "n": note, "u": until or None,
         "by": str(user_id) if user_id else None})
    audit(tx, "ipam.reserve_add", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}", ip=ip,
          after={"from": str(a), "to": str(b), "note": note, "until": str(until) if until else None})
    return {"id": str(r["id"])}


def del_reserve(tx: Tx, tenant_id: Any, rid: str, user_id: Any, ip: str | None) -> None:
    r = tx.fetchone("""DELETE FROM ipam_reserve WHERE id = %(i)s
                       RETURNING site_id, host(ip_from) AS f, host(ip_to) AS t, note""", {"i": rid})
    if not r:
        raise NotFound("vyhrazení neexistuje")
    audit(tx, "ipam.reserve_del", tenant_id=tenant_id, user_id=user_id, target=f"site:{r['site_id']}", ip=ip,
          before={"from": r["f"], "to": r["t"], "note": r["note"]})


def add_subnet(tx: Tx, tenant_id: Any, site_id: Any | None, data: dict, user_id: Any, ip: str | None) -> dict:
    """Record-only subnet (site) or customer plan (site_id None)."""
    net = _net(data.get("cidr"))
    if "/" not in str(data.get("cidr")) or str(net) != str(data.get("cidr")).strip():
        raise ServiceError(f"zadej podsíť přesně, např. {net}")
    if not 8 <= net.prefixlen <= 30:
        raise ServiceError("podsíť /8 až /30")
    vlan = data.get("vlan_id")
    if vlan not in (None, ""):
        if not isinstance(vlan, int) or isinstance(vlan, bool) or not 1 <= vlan <= 4094:
            raise ServiceError("VLAN 1–4094")
    else:
        vlan = None
    name = _clean_note(data.get("name"), 60)
    note = _clean_note(data.get("note"))
    if site_id is not None and not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
        raise NotFound("lokalita neexistuje")
    if tx.fetchone("""SELECT 1 FROM ipam_subnet WHERE cidr = %(c)s::cidr AND site_id IS NOT DISTINCT FROM %(s)s::uuid""",
                   {"c": str(net), "s": str(site_id) if site_id else None}):
        raise ServiceError("tahle podsíť už v evidenci je")
    r = tx.fetchone(
        """INSERT INTO ipam_subnet (tenant_id, site_id, cidr, name, vlan_id, note, created_by)
           VALUES (%(t)s, %(s)s, %(c)s::cidr, %(n)s, %(v)s, %(o)s, %(by)s) RETURNING id""",
        {"t": str(tenant_id), "s": str(site_id) if site_id else None, "c": str(net), "n": name, "v": vlan, "o": note,
         "by": str(user_id) if user_id else None})
    audit(tx, "ipam.subnet_add", tenant_id=tenant_id, user_id=user_id,
          target=f"site:{site_id}" if site_id else f"tenant:{tenant_id}", ip=ip,
          after={"cidr": str(net), "name": name, "vlan_id": vlan, "plan": site_id is None})
    return {"id": str(r["id"])}


def del_subnet(tx: Tx, tenant_id: Any, sid: str, user_id: Any, ip: str | None) -> None:
    r = tx.fetchone("DELETE FROM ipam_subnet WHERE id = %(i)s RETURNING site_id, cidr::text AS cidr, name", {"i": sid})
    if not r:
        raise NotFound("podsíť v evidenci neexistuje")
    audit(tx, "ipam.subnet_del", tenant_id=tenant_id, user_id=user_id,
          target=f"site:{r['site_id']}" if r["site_id"] else f"tenant:{tenant_id}", ip=ip,
          before={"cidr": r["cidr"], "name": r["name"]})
