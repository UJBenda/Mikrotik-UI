"""Site overview: gateway and uplink summary, internet latency, the busiest APs and clients, what is being watched.

Only reads what other modules already collect (inventories, hourly traffic aggregates, clients, links, port
health, alerts, `wanprobe`). What is not measured comes back as None / an empty list and the interface does not
show it.
"""
from __future__ import annotations

from typing import Any

from . import alertmute
from .db import Tx

WIFI_IFACE_RE = r"^(wifi|wlan|cap)"
WIRED_IFACE_RE = r"^(ether|sfp|qsfp|combo)"
_BYTES = "sum((coalesce(h.rx_bps_avg, 0) + coalesce(h.tx_bps_avg, 0)) * 450)::bigint"   # bps × 3600 s / 8


def site_dash(tx: Tx, site_id: Any, hours: int = 24) -> dict:
    from . import infra, inventory, porthealth, wanprobe, wlink

    p = {"s": str(site_id), "h": int(hours)}
    devs = tx.fetchall(
        """SELECT id, coalesce(nullif(identity, ''), serial) AS name, model, ros_version, role::text AS role,
                  state::text AS state, host(tunnel_ip) AS ip, managed_at IS NOT NULL AS managed
           FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY created_at""", p)
    names = {str(d["id"]): d["name"] for d in devs}
    counts: dict[str, int] = {}
    for d in devs:
        counts[d["role"]] = counts.get(d["role"], 0) + 1
    counts["links"] = int(tx.fetchone("SELECT count(*) AS n FROM wlink WHERE site_id = %(s)s AND kind <> 'foreign'", p)["n"])
    counts["clients"] = int(tx.fetchone(
        "SELECT count(*) AS n FROM client WHERE site_id = %(s)s AND last_seen > now() - interval '15 minutes'", p)["n"])
    counts["offline"] = sum(1 for d in devs if d["state"] == "offline")
    counts["managed"] = sum(1 for d in devs if d["managed"])
    counts["watched"] = len(devs) - counts["managed"]
    counts["foreign"] = int(tx.fetchone("SELECT count(*) AS n FROM ext_device WHERE site_id = %(s)s", p)["n"])
    cl = tx.fetchone(
        """SELECT count(*) FILTER (WHERE ssid IS NULL) AS wired, count(*) FILTER (WHERE ssid IS NOT NULL) AS wifi
           FROM client WHERE site_id = %(s)s AND last_seen > now() - interval '15 minutes'""", p)
    counts["wired"], counts["wifi"] = int(cl["wired"] or 0), int(cl["wifi"] or 0)
    # health by role: how many there are and which are offline (for the Gateway / Switches / Wi-Fi tiles at the top of the overview)
    roles: dict[str, dict] = {}
    for d in devs:
        r = roles.setdefault(d["role"], {"total": 0, "offline": []})
        r["total"] += 1
        if d["state"] == "offline":
            r["offline"].append({"id": str(d["id"]), "name": d["name"]})

    gw = next((d for d in devs if d["role"] == "gateway"), None)
    gateway = None
    if gw:
        inv = inventory.load(tx, gw["id"], ["resource", "addresses", "dhcp_client", "routes_default"])
        res = (inv.get("resource") or [{}])
        res = res[0] if isinstance(res, list) and res else (res if isinstance(res, dict) else {})
        wans = [{"interface": w["interface"], "address": w["address"], "gateway": w["gateway"], "active": bool(w["active"]),
                 "comment": w.get("comment")} for w in infra._wans(inv) if w.get("interface")]
        for w in wans:
            w["month_bytes"] = int(tx.fetchone(
                f"""SELECT coalesce({_BYTES}, 0) AS b FROM interface_hourly h
                    WHERE h.device_id = %(d)s AND h.name = %(i)s AND h.hour >= date_trunc('month', now())""",
                {"d": str(gw["id"]), "i": w["interface"]})["b"] or 0)
        try:
            cpu = int(res.get("cpu-load")) if res.get("cpu-load") not in (None, "") else None
        except (TypeError, ValueError):
            cpu = None
        gateway = {"id": str(gw["id"]), "name": gw["name"], "model": gw["model"], "version": gw["ros_version"],
                   "state": gw["state"], "ip": gw["ip"], "uptime": res.get("uptime"), "cpu": cpu, "wans": wans}

    aps = tx.fetchall(
        f"""SELECT h.device_id, {_BYTES} AS bytes FROM interface_hourly h JOIN device d ON d.id = h.device_id
            WHERE d.site_id = %(s)s AND h.hour > now() - make_interval(hours => %(h)s) AND h.name ~ %(re)s
              -- rádio, které drží spoj mezi dvěma našimi zařízeními, není AP pro klienty (patří do Spojů)
              AND NOT EXISTS (SELECT 1 FROM wlink l WHERE l.kind <> 'foreign'
                              AND ((l.a_device = h.device_id AND l.a_iface = h.name)
                                   OR (l.b_device = h.device_id AND l.b_iface = h.name)))
            GROUP BY h.device_id ORDER BY 2 DESC LIMIT 15""", dict(p, re=WIFI_IFACE_RE))
    # the end of a radio link without Wi-Fi clients is not an AP, even when its interface is named differently than in the link
    link_ends = {str(x) for r in tx.fetchall(
        "SELECT a_device, b_device FROM wlink WHERE site_id = %(s)s AND kind <> 'foreign'", p)
        for x in (r["a_device"], r["b_device"])}
    wcl = {str(r["device_id"]): r for r in tx.fetchall(
        """SELECT device_id, count(*) AS n, round(avg(substring(signal from '^-?[0-9]+')::int))::int AS signal
           FROM client WHERE site_id = %(s)s AND ssid IS NOT NULL AND device_id IS NOT NULL
             AND last_seen > now() - interval '15 minutes' GROUP BY device_id""", p)}
    top_aps = [{"device_id": str(r["device_id"]), "name": names.get(str(r["device_id"]), "?"), "bytes": int(r["bytes"] or 0),
                "clients": int(wcl.get(str(r["device_id"]), {}).get("n") or 0)} for r in aps
               if str(r["device_id"]) not in link_ends or wcl.get(str(r["device_id"]))][:5]
    # Busiest switches: traffic on wired ports. Every switched frame comes in on one port and leaves on another,
    # so half of the sum (receive + send over all ports) ≈ how much data passed the device. An AP with a switch
    # (hAP) thus has its Wi-Fi traffic among the APs and what only flows through it over cable here.
    sw = tx.fetchall(
        f"""SELECT h.device_id, {_BYTES} AS bytes, count(DISTINCT h.name) FILTER (
                       WHERE coalesce(h.rx_bps_avg, 0) + coalesce(h.tx_bps_avg, 0) > 0) AS ports
            FROM interface_hourly h JOIN device d ON d.id = h.device_id
            WHERE d.site_id = %(s)s AND h.hour > now() - make_interval(hours => %(h)s) AND h.name ~ %(re)s
            GROUP BY h.device_id ORDER BY 2 DESC LIMIT 5""", dict(p, re=WIRED_IFACE_RE))
    top_switches = [{"device_id": str(r["device_id"]), "name": names.get(str(r["device_id"]), "?"),
                     "bytes": int(r["bytes"] or 0) // 2, "ports": int(r["ports"] or 0)} for r in sw if int(r["bytes"] or 0) > 0]
    # Wi-Fi client signal distribution (an average per AP hides a few clients with a weak signal)
    sh = tx.fetchone(
        """WITH c AS (SELECT substring(signal from '^-?[0-9]+')::int AS s FROM client
                      WHERE site_id = %(s)s AND ssid IS NOT NULL AND signal ~ '^-?[0-9]+'
                        AND last_seen > now() - interval '15 minutes')
           SELECT count(*) FILTER (WHERE s >= -50) AS b50, count(*) FILTER (WHERE s < -50 AND s >= -60) AS b60,
                  count(*) FILTER (WHERE s < -60 AND s >= -67) AS b67, count(*) FILTER (WHERE s < -67 AND s >= -75) AS b75,
                  count(*) FILTER (WHERE s < -75) AS b99 FROM c""", p)
    signal_hist = [{"from": lo, "to": hi, "clients": int(sh[k] or 0)} for k, lo, hi in
                   (("b50", -50, None), ("b60", -60, -50), ("b67", -67, -60), ("b75", -75, -67), ("b99", None, -75))]
    signal = [{"device_id": k, "name": names.get(k, "?"), "signal": v["signal"], "clients": int(v["n"])}
              for k, v in wcl.items() if v["signal"] is not None]

    # a wired client alone on a port: port traffic = client traffic (we have no traffic history for Wi-Fi clients)
    top_clients = tx.fetchall(
        f"""WITH c AS (SELECT device_id, port, min(mac) AS mac, min(coalesce(nullif(hostname, ''), mac)) AS name
                       FROM client WHERE site_id = %(s)s AND ssid IS NULL AND device_id IS NOT NULL
                         AND port IS NOT NULL AND port <> '?' AND last_seen > now() - make_interval(hours => %(h)s)
                       GROUP BY device_id, port HAVING count(*) = 1)
            SELECT c.mac, c.name, c.device_id, c.port, {_BYTES} AS bytes
            FROM c JOIN interface_hourly h ON h.device_id = c.device_id AND h.name = c.port
            WHERE h.hour > now() - make_interval(hours => %(h)s)
            GROUP BY c.mac, c.name, c.device_id, c.port ORDER BY 5 DESC LIMIT 6""", p)
    top_clients = [{"mac": r["mac"], "name": r["name"], "device": names.get(str(r["device_id"]), "?"), "port": r["port"],
                    "device_id": str(r["device_id"]),
                    "bytes": int(r["bytes"] or 0)} for r in top_clients if int(r["bytes"] or 0) > 0]

    links = [{"id": ln["id"], "name": ln["name"], "kind": ln["kind"], "state": ln["state"], "score": ln["score"]}
             for ln in wlink.site_links(tx, site_id)]
    ports = [{"device_id": did, "device": names.get(did, "?"), "port": port, "level": h["level"], "why": h["why"],
              "top": h["top"], "errors_24h": h["errors_24h"]}
             for (did, port), h in porthealth.site_health(tx, site_id).items() if h["level"] in ("warning", "critical")]
    order = {"down": 0, "bad": 1, "degraded": 2, "unknown": 3, "ok": 4}
    links.sort(key=lambda x: (order.get(x["state"], 3), x["name"]))
    ports.sort(key=lambda x: (x["level"] != "critical", x["device"], x["port"]))

    wf = tx.fetchone(
        """SELECT count(*) FILTER (WHERE kind = 'connected') AS ok, count(*) FILTER (WHERE kind = 'auth_fail') AS fail
           FROM wifi_event WHERE site_id = %(s)s AND at > now() - make_interval(hours => %(h)s)""", p)
    todo = tx.fetchall(
        """SELECT a.id, a.kind, a.severity::text AS severity, a.subject, a.message, a.opened_at, a.device_id,
                  coalesce(nullif(d.identity, ''), d.serial) AS device
           FROM alert a JOIN device d ON d.id = a.device_id
           WHERE d.site_id = %(s)s AND a.resolved_at IS NULL AND NOT {MUTED}
           ORDER BY a.severity DESC, a.opened_at DESC LIMIT 6""".replace("{MUTED}", alertmute.IS_MUTED), p)
    todo_n = int(tx.fetchone(
        """SELECT count(*) AS n FROM alert a JOIN device d ON d.id = a.device_id
           WHERE d.site_id = %(s)s AND a.resolved_at IS NULL AND NOT {MUTED}""".replace("{MUTED}", alertmute.IS_MUTED), p)["n"])
    # services from NetFlow (port and protocol); only when the site has flows
    from .flow import service_name
    svc = tx.fetchall(
        """SELECT proto, port, sum(bytes_up + bytes_down) AS bytes FROM flow_hourly
           WHERE site_id = %(s)s AND hour > now() - make_interval(hours => %(h)s)
           GROUP BY proto, port ORDER BY 3 DESC LIMIT 40""", p)
    merged: dict[str, int] = {}
    for r in svc:
        k = "" if (int(r["proto"]), int(r["port"])) == (0, 0) else service_name(int(r["proto"]), int(r["port"]))
        merged[k] = merged.get(k, 0) + int(r["bytes"] or 0)
    other = merged.pop("", 0)
    top = sorted(merged.items(), key=lambda x: -x[1])
    services = [{"name": k, "bytes": v} for k, v in top[:4] if v > 0]
    rest = other + sum(v for _, v in top[4:])
    if rest > 0:
        services.append({"name": "", "bytes": rest})      # "other" – the interface fills in the text
    return {"hours": int(hours), "gateway": gateway, "counts": counts, "roles": roles, "signal_hist": signal_hist,
            "services": services, "probe": wanprobe.series(tx, site_id, hours),
            "top_aps": top_aps, "top_switches": top_switches, "top_clients": top_clients, "links": links[:6], "ports": ports[:6], "signal": signal,
            "wifi_auth": {"ok": int(wf["ok"] or 0), "fail": int(wf["fail"] or 0)},
            "todo": [dict(t, id=str(t["id"]), device_id=str(t["device_id"])) for t in todo], "todo_total": todo_n,
            "vpn": vpn_tile(tx, site_id)}


def vpn_tile(tx: Tx, site_id: Any) -> dict | None:
    """VPN tile in the overview: how many clients are connected now (handshake within 3 min) per server, suspicion,
    expiring validity. None = the site has no VPN."""
    from . import inventory, vpn, vpnwatch
    from .takeover import _zone_gateway

    servers = tx.fetchall("SELECT id, name FROM vpn_server WHERE site_id = %(s)s ORDER BY created_at", {"s": str(site_id)})
    if not servers:
        return None
    _gw, d, _why = _zone_gateway(tx, site_id)
    peers = {}
    if d is not None:
        peers = {str(p.get("comment")): p for p in inventory.load(tx, d["id"], ["wg_peers"]).get("wg_peers") or []
                 if isinstance(p, dict)}
    by = {str(s["id"]): {"name": s["name"], "connected": 0, "clients": 0} for s in servers}
    suspect = expiring = 0
    for c in tx.fetchall(
            """SELECT c.id, c.server_id, (c.flag_at > now() - interval '1 day') AS suspect,
                      (c.expires_at BETWEEN now() AND now() + interval '3 days') AS expiring
               FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
               WHERE s.site_id = %(s)s AND c.state = 'active'""", {"s": str(site_id)}):
        b = by[str(c["server_id"])]
        b["clients"] += 1
        hs = vpnwatch.secs((peers.get(vpn.peer_comment(c["id"])) or {}).get("last-handshake"))
        if hs is not None and hs <= vpnwatch.ACTIVE_S:
            b["connected"] += 1
        suspect += bool(c["suspect"])
        expiring += bool(c["expiring"])
    return {"connected": sum(b["connected"] for b in by.values()), "servers": list(by.values()),
            "suspect": suspect, "expiring": expiring}
