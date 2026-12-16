"""Site clients: correlation of DHCP, ARP, bridge MAC tables and wifi registrations.

Location of a wired client: in the bridge host tables a MAC is seen on many ports (uplinks). The real port is the one
where the MAC is and which is NOT an uplink (a port on which the device has an MNDP/LLDP neighbour). When the MAC is
only on uplinks, the client is behind an unmanaged device – the edge port with the most MACs is chosen.
A wifi client has an exact location from the registration table (AP, interface, SSID, signal).
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .db import Database, operator_scope, tenant_scope

# inventory sections the correlation needs (the worker does not load the rest)
SECTIONS = ["interfaces", "neighbors", "dhcp_leases", "arp", "bridge_hosts", "wifi_clients", "wireless_clients",
            "wifi", "wifi_radios"]
RETENTION_DAYS = 90
SESSION_STALE_MIN = 20  # a session unconfirmed for longer (the worker stopped, the site offline) ends at the last confirmation


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _mac(v: Any) -> str:
    return str(v or "").upper()


def uplink_ports(inv: dict, infra_macs: set[str]) -> set[str]:
    """Ports leading to managed devices (the MNDP/LLDP neighbour is ours)."""
    out = set()
    for n in _rows(inv, "neighbors"):
        if _mac(n.get("mac-address")) not in infra_macs:
            continue
        for part in str(n.get("interface", "")).split(","):
            if part:
                out.add(part)
    return out


def port_kinds(devices: list[dict], invs: dict[str, dict], owner: dict[str, str]) -> tuple[dict, dict]:
    """From the MAC address tables: ({(device, port): managed devices seen behind the port}, {device: upward port}).

    The "upward" port is the one through which the device sees the gateway (the network root). Such a port is never a
    client port – the device sees the whole network through it. The map uses the same rule; MNDP/LLDP neighbours are not
    enough for it (an AP behind an unmanaged switch or a foreign wireless link does not "hear" any managed device).
    Without a known gateway the port behind which the most managed devices are seen is taken."""
    infra_seen: dict[tuple[str, str], set[str]] = defaultdict(set)
    for d in devices:
        did = str(d["id"])
        for h in _rows(invs.get(did, {}), "bridge_hosts"):
            if _true(h.get("local")):
                continue
            b = owner.get(_mac(h.get("mac-address")))
            port = str(h.get("on-interface") or "")
            if b and b != did and port:
                infra_seen[(did, port)].add(b)
    root = next((str(d["id"]) for d in devices if d.get("role") == "gateway"), None)
    upstream: dict[str, str] = {}
    for d in devices:
        did = str(d["id"])
        mine = {p: bs for (a, p), bs in infra_seen.items() if a == did}
        if not mine or did == root:
            continue
        via_root = sorted((-len(bs), p) for p, bs in mine.items() if root in bs) if root else []
        if via_root:
            upstream[did] = via_root[0][1]
        elif not root:
            best = sorted((-len(bs), p) for p, bs in mine.items())
            if len(best) == 1 or best[0][0] < best[1][0]:
                upstream[did] = best[0][1]
    return infra_seen, upstream


def site_hints(tx: Any, site_id: Any) -> dict:
    """What the site map (infra.site_infra with memory) knows about ports: each device's upward port, ports behind which a
    managed device is connected directly ({(parent, port): child}), and ports behind which the map knows of an unmanaged
    switch (hub node).
    MAC tables from a single inventory are not enough for that – a device does not always see the gateway MAC on its
    uplink (CRS with a bond, older APs) and devices are read at different times, so a client that already expired
    downstream "hangs" only higher up."""
    from . import infra, inventory

    devs = tx.fetchall("""SELECT id, serial, identity, model, role::text AS role, state::text AS state, ros_version
                          FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline', 'provisioning')""",
                       {"s": str(site_id)})
    if not devs:
        return {"up": {}, "direct": {}, "hub": set(), "cable": set()}
    invs = {str(d["id"]): inventory.load(tx, d["id"], infra.SECTIONS) for d in devs}
    tree = infra.site_infra(devs, invs, infra.load_state(tx, site_id))
    nodes = {n["id"]: n for n in tree["nodes"]}
    up: dict[str, str] = {}
    direct: dict[tuple[str, str], str] = {}
    hub: set[tuple[str, str]] = set()
    for n in tree["nodes"]:
        par = nodes.get(n.get("parent")) if n.get("parent") else None
        if n.get("kind") == "hub":
            if par and n.get("parent_port"):
                hub.add((str(par["id"]), str(n["parent_port"])))
            continue
        if n.get("uplink_port"):
            up[str(n["id"])] = str(n["uplink_port"])
        if par and par.get("kind") != "hub" and n.get("parent_port"):
            direct[(str(par["id"]), str(n["parent_port"]))] = str(n["id"])
    return {"up": up, "direct": direct, "hub": hub, "cable": infra.cable_pairs(devs, invs)}


def correlate(devices: list[dict], invs: dict[str, dict], hints: dict | None = None) -> list[dict]:
    """`hints` = site_hints: upward ports and direct links by the map (without them only from MAC tables)."""
    hints = hints or {}
    hint_up: dict[str, str] = hints.get("up") or {}
    direct: dict = hints.get("direct") or {}
    hubs: set = hints.get("hub") or set()
    cables: set = hints.get("cable") or set()
    infra_macs: set[str] = set()
    owner: dict[str, str] = {}
    for d in devices:
        for i in _rows(invs.get(str(d["id"]), {}), "interfaces"):
            if i.get("mac-address"):
                infra_macs.add(_mac(i["mac-address"]))
                owner.setdefault(_mac(i["mac-address"]), str(d["id"]))
    infra_seen, upstream = port_kinds(devices, invs, owner)
    # a wireless link between managed devices: (device, interface) → peer. Behind such a "port"
    # there cannot be a switch – a MAC seen only on the link belongs somewhere behind its far end.
    link_peer: dict[tuple[str, str], str] = {}
    for d in devices:
        did = str(d["id"])
        for r in _rows(invs.get(did, {}), "wifi_clients") + _rows(invs.get(did, {}), "wireless_clients"):
            peer = owner.get(_mac(r.get("mac-address")))
            if peer and peer != did and r.get("interface"):
                link_peer[(did, str(r["interface"]))] = peer
    names = {str(d["id"]): d.get("identity") or d.get("serial") for d in devices}

    clients: dict[str, dict] = {}

    def get(mac: str) -> dict:
        return clients.setdefault(mac, {"mac": mac, "ip": None, "hostname": None, "device_id": None,
                                        "device": None, "port": None, "vlan": None, "wifi": None,
                                        "dhcp_status": None, "candidates": 0})

    # 1) identita: DHCP a ARP
    for d in devices:
        inv = invs.get(str(d["id"]), {})
        for l in _rows(inv, "dhcp_leases"):
            mac = _mac(l.get("active-mac-address") or l.get("mac-address"))
            if not mac or mac in infra_macs:
                continue
            c = get(mac)
            c["ip"] = l.get("active-address") or l.get("address") or c["ip"]
            c["hostname"] = l.get("host-name") or c["hostname"]
            c["dhcp_status"] = l.get("status") or c["dhcp_status"]
        for a in _rows(inv, "arp"):
            mac = _mac(a.get("mac-address"))
            if mac and mac not in infra_macs and (a.get("complete") is None or _true(a.get("complete"))):
                c = get(mac)
                c["ip"] = c["ip"] or a.get("address")

    # 2) location: wifi (exact)
    # With CAPsMAN the table of connected clients is on the manager – but the client belongs to the AP whose radio holds it.
    from .wifidiag import iface_map

    cap_of = iface_map(devices, invs)
    wifi_seen: set[str] = set()
    for d in devices:
        did = str(d["id"])
        inv = invs.get(did, {})
        for r in _rows(inv, "wifi_clients") + _rows(inv, "wireless_clients"):
            mac = _mac(r.get("mac-address"))
            if not mac:
                continue
            c = get(mac)
            ap = cap_of.get((did, str(r.get("interface") or "")))
            if ap and ap["ap_id"] != did and ap["ap_id"] in names:
                c.update(device_id=ap["ap_id"], device=names[ap["ap_id"]], port=ap["radio"], via_capsman=did,
                         wifi={"ssid": r.get("ssid"), "signal": r.get("signal") or r.get("signal-strength"),
                               "tx_rate": r.get("tx-rate"), "rx_rate": r.get("rx-rate"), "uptime": r.get("uptime")})
                c["ip"] = c["ip"] or r.get("last-ip")
                wifi_seen.add(mac)
                continue
            c.update(device_id=did, device=names[did], port=r.get("interface"),
                     wifi={"ssid": r.get("ssid"), "signal": r.get("signal") or r.get("signal-strength"),
                           "tx_rate": r.get("tx-rate"), "rx_rate": r.get("rx-rate"), "uptime": r.get("uptime")})
            c["ip"] = c["ip"] or r.get("last-ip")
            wifi_seen.add(mac)

    # 3) location: wire from the bridge host tables. Kind of port where the MAC is seen:
    # edge   – no managed device behind the port → the client really is here,
    # shared – a managed device is behind the port too (the client hangs on an unmanaged switch between them),
    # up     – the upward port to the gateway; the device sees the whole network through it, the client is never there.
    port_count: dict[tuple[str, str], int] = defaultdict(int)
    seen: dict[str, list[tuple[str, str, Any, str]]] = defaultdict(list)
    for d in devices:
        did = str(d["id"])
        inv = invs.get(did, {})
        uplinks = uplink_ports(inv, infra_macs)
        for h in _rows(inv, "bridge_hosts"):
            if _true(h.get("local")):
                continue
            mac = _mac(h.get("mac-address"))
            port = str(h.get("on-interface") or "")
            if not mac or not port or mac in infra_macs:
                continue
            port_count[(did, port)] += 1
            kind = ("up" if upstream.get(did) == port or hint_up.get(did) == port else
                    "shared" if port in uplinks or infra_seen.get((did, port)) else "edge")
            seen[mac].append((did, port, h.get("vid"), kind))
    for mac, places in seen.items():
        c = get(mac)
        if mac in wifi_seen:
            # the VLAN of a wifi client is filled in from the AP's bridge host table
            for did, port, vid, _ in places:
                if did == c["device_id"] and vid:
                    c["vlan"] = vid
            continue
        edge = [p for p in places if p[3] == "edge"]
        shared = [p for p in places if p[3] == "shared"]
        if edge:
            pick = min(edge, key=lambda p: port_count[(p[0], p[1])])
            c["candidates"] = len(edge)
            if len({p[0] for p in edge}) > 1:
                # an edge port on two devices at once: the client is moving, a loop or a faulty switch
                c["uncertain"] = True
        elif shared:
            # deepest = the port behind which the fewest managed devices are (and the fewest MACs)
            pick = min(shared, key=lambda p: (len(infra_seen.get((p[0], p[1]), ())), port_count[(p[0], p[1])]))
            child = direct.get((pick[0], pick[1]))
            if child and (pick[0], pick[1]) in cables:
                # the port is provably a cable to a single neighbour (mutual LLDP/MNDP): there is no switch, the client is
                # somewhere behind the child, even if its table currently shows it on the upward port or not at all
                c["uncertain"] = True
            elif child and (pick[0], pick[1]) not in hubs and not any(p[0] == child and p[3] == "up" for p in places):
                # the map knows a managed device is connected directly behind the port, and that one does not see the client at all: the client is
                # somewhere behind it, its table just did not show it right now – that is not an unmanaged switch. If the child
                # saw it on its upward port, the client is between them (a real switch) and the finding stands.
                c["uncertain"] = True
            else:
                c["shared"] = True
        else:
            # the MAC is seen only on upward ports (client just disconnected, incomplete tables) – the least bad guess
            pick = min(places, key=lambda p: port_count[(p[0], p[1])])
            c["uncertain"] = True
        did, port, vid, _ = pick
        far = link_peer.get((did, port))
        if far and pick[3] != "edge":
            # only on a wireless link: the client is somewhere behind the peer, the exact port is unknown
            c.pop("shared", None)
            c.update(device_id=far, device=names[far], port="?", vlan=vid, uncertain=True, via_link=True)
            continue
        c.update(device_id=did, device=names[did], port=port, vlan=vid)
    # how many wired clients share a port: more than one (or a port shared with a managed device)
    # means an unmanaged switch behind the port
    per_port: dict[tuple[str, str], int] = defaultdict(int)
    for c in clients.values():
        if c["device_id"] and not c["wifi"] and not c.get("via_link") and not c.get("uncertain"):
            per_port[(c["device_id"], c["port"])] += 1
    for c in clients.values():
        if c["device_id"] and not c["wifi"]:
            c["port_clients"] = per_port.get((c["device_id"], c["port"]), 1)
            c["unmanaged"] = bool(c.get("shared")) or c["port_clients"] > 1

    return sorted(clients.values(), key=lambda c: (c["device"] or "~", c["port"] or "", c["ip"] or "", c["mac"]))


def present(c: dict) -> bool:
    """Is the client really connected? (seen on a port / in wifi or a valid DHCP lease)"""
    return bool(c.get("port")) or c.get("dhcp_status") == "bound"


_UPSERT = """
INSERT INTO client (tenant_id, site_id, mac, ip, hostname, device_id, device, port, vlan, ssid, signal, loc, loc_runs)
SELECT %(t)s, %(s)s, x.mac, x.ip, x.hostname, x.device_id::uuid, x.device, x.port, x.vlan, x.ssid, x.signal, x.loc, 1
FROM jsonb_to_recordset(%(rows)s) AS x(mac text, ip text, hostname text, device_id text, device text,
                                       port text, vlan text, ssid text, signal text, loc text)
ON CONFLICT (site_id, mac) DO UPDATE SET
  last_seen = now(),
  -- kolik inventur po sobě stejné místo a stejný druh místa (počítá se před přepsáním polohy níže)
  loc_runs = CASE WHEN client.loc IS NOT DISTINCT FROM EXCLUDED.loc AND client.device_id IS NOT DISTINCT FROM EXCLUDED.device_id
                       AND client.port IS NOT DISTINCT FROM EXCLUDED.port AND client.last_seen > now() - interval '20 minutes'
                  THEN least(client.loc_runs + 1, 1000) ELSE 1 END,
  loc = EXCLUDED.loc,
  ip = coalesce(EXCLUDED.ip, client.ip), hostname = coalesce(EXCLUDED.hostname, client.hostname),
  device_id = coalesce(EXCLUDED.device_id, client.device_id), device = coalesce(EXCLUDED.device, client.device),
  port = coalesce(EXCLUDED.port, client.port), vlan = coalesce(EXCLUDED.vlan, client.vlan),
  ssid = EXCLUDED.ssid, signal = EXCLUDED.signal
"""


def _row(c: dict) -> dict:
    def t(v: Any, n: int) -> str | None:
        return str(v)[:n] if v not in (None, "") else None

    w = c.get("wifi") or {}
    return {"mac": c["mac"], "ip": t(c.get("ip"), 45), "hostname": t(c.get("hostname"), 255),
            "device_id": c.get("device_id"), "device": t(c.get("device"), 200), "port": t(c.get("port"), 100),
            "vlan": t(c.get("vlan"), 20), "ssid": t(w.get("ssid"), 64), "signal": t(w.get("signal"), 20),
            # a certain location = an edge port; an estimate on a shared / backbone port does not count into MAC flapping
            "firm": not (c.get("shared") or c.get("uncertain") or c.get("via_link")),
            "loc": "link" if c.get("via_link") else "uncertain" if c.get("uncertain") else "shared" if c.get("shared") else "edge"}


def record(db: Database) -> int:
    """Worker step: stores the current clients of all sites into history. Returns the count."""
    import re

    from . import inventory

    with operator_scope(db) as tx:
        sites = tx.fetchall("""SELECT DISTINCT tenant_id, site_id FROM device
                               WHERE state = 'adopted' AND site_id IS NOT NULL""")
    n = 0
    for s in sites:
        with tenant_scope(db, s["tenant_id"]) as tx:
            devs = tx.fetchall("""SELECT id, serial, identity, role::text AS role FROM device
                                  WHERE site_id = %(s)s AND state IN ('adopted', 'offline')""",
                               {"s": str(s["site_id"])})
            invs = {str(d["id"]): inventory.load(tx, d["id"], SECTIONS) for d in devs}
            found = correlate(devs, invs, site_hints(tx, s["site_id"]))
            rows = [_row(c) for c in found
                    if present(c) and re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", c["mac"])]
            # unmanaged switches: records of ports where something branches (new ones raise an alert)
            from . import unmanaged

            unmanaged.record(tx, s["tenant_id"], s["site_id"], unmanaged.detect(found), have_clients=bool(rows))
            if rows:
                tx.execute(_UPSERT, {"t": str(s["tenant_id"]), "s": str(s["site_id"]), "rows": rows})
            _sessions(tx, s["tenant_id"], s["site_id"], rows)
            # client moves between ports / APs: location over time (time travel) and MAC flapping
            from . import timemachine

            timemachine.record_moves(tx, s["tenant_id"], s["site_id"], rows)
            n += len(rows)
    with operator_scope(db) as tx:
        # sites that stopped reporting: sessions end when they were last confirmed
        tx.execute("""UPDATE client_session SET ended_at = seen_at
                      WHERE ended_at IS NULL AND seen_at < now() - make_interval(mins => %(m)s)""", {"m": SESSION_STALE_MIN})
    return n


def _sessions(tx, tenant_id: Any, site_id: Any, rows: list[dict]) -> None:
    """Site client sessions: open / confirm for those present, end for the others."""
    macs = ",".join(r["mac"] for r in rows)
    # the worker stopped longer than SESSION_STALE_MIN → old sessions ended then, not now
    tx.execute("""UPDATE client_session SET ended_at = seen_at WHERE site_id = %(s)s AND ended_at IS NULL
                  AND seen_at < now() - make_interval(mins => %(m)s)""", {"s": str(site_id), "m": SESSION_STALE_MIN})
    tx.execute("""UPDATE client_session SET ended_at = now() WHERE site_id = %(s)s AND ended_at IS NULL
                  AND NOT (mac = ANY(string_to_array(%(macs)s, ',')))""", {"s": str(site_id), "macs": macs})
    if not rows:
        return
    tx.execute("""UPDATE client_session SET seen_at = now() WHERE site_id = %(s)s AND ended_at IS NULL
                  AND mac = ANY(string_to_array(%(macs)s, ','))""", {"s": str(site_id), "macs": macs})
    tx.execute(
        """INSERT INTO client_session (tenant_id, site_id, mac, wifi, device, port, ssid, vlan)
           SELECT %(t)s, %(s)s, x.mac, x.ssid IS NOT NULL OR x.signal IS NOT NULL, x.device, x.port, x.ssid, x.vlan
           FROM jsonb_to_recordset(%(rows)s) AS x(mac text, device text, port text, vlan text, ssid text, signal text)
           WHERE NOT EXISTS (SELECT 1 FROM client_session o WHERE o.site_id = %(s)s AND o.mac = x.mac AND o.ended_at IS NULL)""",
        {"t": str(tenant_id), "s": str(site_id), "rows": rows})


def timeline(tx, site_id: Any, hours: int = 24, now: Any = None) -> dict:
    """Number of connected clients over time: {from, to, step_min, points: [{t, total, wifi}]}."""
    import datetime as dt

    hours = max(1, min(24 * RETENTION_DAYS, int(hours)))
    step = 5 if hours <= 6 else 15 if hours <= 24 else 60 if hours <= 24 * 7 else 240
    now = now or dt.datetime.now(dt.timezone.utc)
    end = now.replace(second=0, microsecond=0)
    end -= dt.timedelta(minutes=end.minute % (step if step < 60 else 60))
    if step > 60:
        end -= dt.timedelta(hours=end.hour % (step // 60))
    start = end - dt.timedelta(hours=hours)
    rows = tx.fetchall(
        """SELECT g AS t, count(s.mac) AS total, count(s.mac) FILTER (WHERE s.wifi) AS wifi
           FROM generate_series(%(a)s::timestamptz, %(b)s::timestamptz, make_interval(mins => %(step)s)) g
           LEFT JOIN client_session s ON s.site_id = %(s)s AND s.started_at <= g
                AND (s.ended_at IS NULL OR s.ended_at > g)
           GROUP BY g ORDER BY g""", {"a": start, "b": end, "step": step, "s": str(site_id)})
    first = tx.fetchone("SELECT min(started_at) AS t FROM client_session WHERE site_id = %(s)s", {"s": str(site_id)})
    return {"from": start, "to": end, "step_min": step, "since": first["t"] if first else None,
            "points": [{"t": r["t"], "total": r["total"], "wifi": r["wifi"]} for r in rows]}


def at(tx, site_id: Any, when: Any) -> list[dict]:
    """Clients connected at a given moment (by sessions), with data from the client history."""
    return tx.fetchall(
        """SELECT s.mac, c.ip, c.hostname, c.device_id, s.device, s.port, s.vlan, s.ssid, NULL AS signal,
                  c.first_seen, c.last_seen, s.wifi AS was_wifi, s.started_at, s.ended_at,
                  s.ended_at IS NULL AS online
           FROM client_session s LEFT JOIN client c ON c.site_id = s.site_id AND c.mac = s.mac
           WHERE s.site_id = %(s)s AND s.started_at <= %(w)s AND (s.ended_at IS NULL OR s.ended_at > %(w)s)
           ORDER BY s.device NULLS LAST, s.port, s.mac LIMIT 5000""", {"s": str(site_id), "w": when})


def purge(db: Database, days: int = RETENTION_DAYS) -> int:
    with operator_scope(db) as tx:
        tx.execute("DELETE FROM client_session WHERE ended_at < now() - make_interval(days => %(d)s)", {"d": days})
        return tx.execute("DELETE FROM client WHERE last_seen < now() - make_interval(days => %(d)s)", {"d": days})


def history(tx, site_id: Any, days: int = 30) -> list[dict]:
    return tx.fetchall(
        """SELECT mac, ip, hostname, device_id, device, port, vlan, ssid, signal, first_seen, last_seen,
                  last_seen > now() - interval '10 minutes' AS online
           FROM client WHERE site_id = %(s)s AND last_seen > now() - make_interval(days => %(d)s)
           ORDER BY last_seen DESC LIMIT 5000""", {"s": str(site_id), "d": days})


def search(tx, q: str, limit: int = 100) -> list[dict]:
    """Searching for a client in all sites of the tenant (MAC, IP, name)."""
    q = q.strip()
    if len(q) < 2:
        return []
    like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return tx.fetchall(
        """SELECT c.mac, c.ip, c.hostname, c.device, c.port, c.vlan, c.ssid, c.first_seen, c.last_seen,
                  c.last_seen > now() - interval '10 minutes' AS online, s.name AS site, c.site_id
           FROM client c JOIN site s ON s.id = c.site_id
           WHERE c.mac ILIKE %(l)s OR c.ip ILIKE %(l)s OR c.hostname ILIKE %(l)s
           ORDER BY c.last_seen DESC LIMIT %(n)s""", {"l": like, "n": limit})
