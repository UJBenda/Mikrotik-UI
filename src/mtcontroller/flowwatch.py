"""Findings from traffic: what is suspicious or unusual in the flows. It only sees who talks to whom and how much,
not the content.

- **port / network scanning, password guessing** – detected by the collector from the untruncated flows of one batch
  (`detect`), because hourly sums merge small attempts into the "other" row. Stored in `flow_finding`.
- **group rule** – a group with the rule "must not talk to the internet" (cameras, machines): a client of the group
  that transferred more than `RULE_MIN_BYTES` to the internet over the last two hours (time and DNS do not count).
- **unusual volume** – a client sent more than three times its usual day in 24 hours and at least 1 GB more.

Everything is reported as alerts on the gateway (`alerts`) and shown in the traffic overview (`site_findings`).
"""

from __future__ import annotations

import time
from typing import Any

from .db import Tx

EPHEMERAL = 32768           # from this port up are the clients' ephemeral ports (Linux 32768+, Windows 49152+)
SCAN_PORTS = 100            # different ports from one client in one collector batch (5 minutes)
SWEEP_PEERS = 200           # different addresses on the same port
SCAN_AVG_BYTES = 5000       # average per attempt – scans are small attempts, not normal traffic
SWEEP_SKIP = {(17, 53), (6, 53), (17, 123), (6, 443), (17, 443), (6, 80)}     # common services with many destinations
BRUTE_FLOWS = 100           # connections of one peer to one management port per batch
BRUTE_PORTS = {(6, 22): "SSH", (6, 23): "Telnet", (6, 3389): "RDP", (6, 8291): "WinBox", (6, 21): "FTP",
               (6, 5900): "VNC", (6, 445): "SMB"}
ACTIVE_MIN = 30             # how long after the last occurrence a collector finding stays active
KEEP_DAYS = 30
RULE_MIN_BYTES = 1_000_000
VOLUME_TIMES = 3
VOLUME_MIN_EXTRA = 1_000_000_000
VOLUME_MIN_DAYS = 3
VOLUME_CACHE_S = 600
# Site monitoring settings (site.flow_watch): key → (default, minimum, maximum); True/False = switch
DEFAULTS: dict[str, Any] = {"scan": True, "scan_ports": SCAN_PORTS, "sweep_peers": SWEEP_PEERS,
                            "brute": True, "brute_flows": BRUTE_FLOWS,
                            "volume": True, "volume_times": VOLUME_TIMES, "volume_extra_mb": VOLUME_MIN_EXTRA // 1_000_000,
                            # busy port (portstats.util_rows): link utilization above % for longer than minutes
                            "port_util": True, "port_util_pct": 80, "port_util_min": 10,
                            # full DHCP pool (alert dhcp_pool_full, IPAM): occupied at least %
                            "pool_full": True, "pool_full_pct": 90}
LIMITS = {"scan_ports": (20, 5000), "sweep_peers": (20, 5000), "brute_flows": (10, 10000), "volume_times": (2, 20),
          "volume_extra_mb": (100, 100000), "port_util_pct": (50, 100), "port_util_min": (5, 240),
          "pool_full_pct": (50, 100)}


def settings(raw: Any) -> dict:
    """Stored settings completed with default values; nonsensical values are replaced by defaults."""
    raw = raw if isinstance(raw, dict) else {}
    out = dict(DEFAULTS)
    for k, v in raw.items():
        if k in LIMITS and isinstance(v, int) and not isinstance(v, bool) and LIMITS[k][0] <= v <= LIMITS[k][1]:
            out[k] = v
        elif k in DEFAULTS and k not in LIMITS and isinstance(v, bool):
            out[k] = v
    return out


def clean(data: Any) -> dict:
    """Validates the settings from the form; only values different from the defaults are stored."""
    from .services import ServiceError

    if not isinstance(data, dict):
        raise ServiceError("čekám objekt s nastavením")
    out = {}
    for k, v in data.items():
        if k in LIMITS:
            lo, hi = LIMITS[k]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ServiceError(f"{k}: celé číslo {lo}–{hi}")
        elif k in DEFAULTS:
            if not isinstance(v, bool):
                raise ServiceError(f"{k}: ano nebo ne")
        else:
            raise ServiceError(f"neznámé nastavení {k}")
        if v != DEFAULTS[k]:
            out[k] = v
    return out


_PRIVATE = """(peer <<= '10.0.0.0/8' OR peer <<= '172.16.0.0/12' OR peer <<= '192.168.0.0/16' OR peer <<= '100.64.0.0/10'
              OR peer <<= '169.254.0.0/16' OR peer <<= '127.0.0.0/8' OR peer <<= '224.0.0.0/3' OR peer <<= 'fc00::/7'
              OR peer <<= 'fe80::/10' OR peer <<= 'ff00::/8' OR peer = '0.0.0.0'::inet)"""
_volume: tuple[float, list[dict]] = (0.0, [])


def detect(agg: dict[tuple, list[int]], conf: dict[str, dict] | None = None) -> list[dict]:
    """From a collector batch {(device, hour, client, peer, proto, port): [out, in, packets, flows]} picks
    port scanning (`scan`), network sweeping on one port (`sweep`) and password guessing (`brute`). Pure function.
    `conf`: monitoring settings per device (from `settings`); without it the defaults."""
    per: dict[tuple, dict] = {}
    out: list[dict] = []
    conf = conf or {}
    of = lambda did: conf.get(did) or DEFAULTS
    for (did, _hour, client, peer, proto, port), (up, down, _pk, flows) in agg.items():
        if peer == "0.0.0.0" and not port:
            continue
        c = per.setdefault((did, client), {"ports": set(), "byport": {}, "bytes": 0, "n": 0})
        if port < EPHEMERAL:          # ephemeral client ports are replies and ordinary connections, not service probing
            c["ports"].add((proto, port))
        c["byport"].setdefault((proto, port), set()).add(peer)
        c["bytes"] += up + down
        c["n"] += 1
        if (proto, port) in BRUTE_PORTS and of(did)["brute"] and flows >= of(did)["brute_flows"]:
            out.append({"device": did, "kind": "brute", "client": client, "peer": peer, "port": port,
                        "detail": {"flows": flows, "service": BRUTE_PORTS[(proto, port)]}})
    for (did, client), c in per.items():
        if not of(did)["scan"]:
            continue
        small = c["bytes"] / max(1, c["n"]) <= SCAN_AVG_BYTES
        if len(c["ports"]) >= of(did)["scan_ports"] and small:
            out.append({"device": did, "kind": "scan", "client": client, "peer": "0.0.0.0", "port": 0,
                        "detail": {"ports": len(c["ports"]), "peers": len({p for s in c["byport"].values() for p in s})}})
            continue
        for (proto, port), peers in c["byport"].items():
            if len(peers) >= of(did)["sweep_peers"] and (proto, port) not in SWEEP_SKIP and small:
                out.append({"device": did, "kind": "sweep", "client": client, "peer": "0.0.0.0", "port": port,
                            "detail": {"peers": len(peers), "proto": proto}})
    return out


def store(tx: Tx, tenant_id: Any, site_id: Any, items: list[dict]) -> None:
    for f in items:
        tx.execute(
            """INSERT INTO flow_finding (tenant_id, site_id, device_id, kind, client, peer, port, detail)
               VALUES (%(t)s, %(s)s, %(d)s, %(k)s, %(c)s::inet, %(p)s::inet, %(port)s, %(det)s)
               ON CONFLICT (device_id, kind, client, peer, port) DO UPDATE SET
                   last_at = now(), hits = flow_finding.hits + 1, detail = EXCLUDED.detail,
                   first_at = CASE WHEN flow_finding.last_at < now() - make_interval(mins => %(a)s::int) THEN now()
                                   ELSE flow_finding.first_at END""",
            {"t": str(tenant_id), "s": str(site_id), "d": f["device"], "k": f["kind"], "c": f["client"], "p": f["peer"],
             "port": int(f["port"]), "det": f["detail"], "a": ACTIVE_MIN})


def _name(tx: Tx, site_id: Any, ip: str) -> str:
    r = tx.fetchone("""SELECT coalesce(nullif(n.label, ''), nullif(c.hostname, '')) AS name FROM client c
                       LEFT JOIN client_note n ON n.tenant_id = c.tenant_id AND n.mac = c.mac
                       WHERE c.site_id = %(s)s AND c.ip = %(ip)s ORDER BY c.last_seen DESC LIMIT 1""",
                    {"s": str(site_id), "ip": ip})
    return f"{r['name']} ({ip})" if r and r["name"] else ip


def _gb(n: int) -> str:
    return f"{n / 1e9:.1f} GB".replace(".", ",") if n >= 1e9 else f"{n / 1e6:.0f} MB"


def _collector(tx: Tx, site_id: Any) -> list[dict]:
    rows = tx.fetchall(
        f"""SELECT tenant_id, site_id, device_id, kind, host(client) AS client, host(peer) AS peer, port, detail, first_at, last_at
            FROM flow_finding WHERE last_at > now() - interval '{ACTIVE_MIN} minutes'
              AND (%(s)s::uuid IS NULL OR site_id = %(s)s::uuid) ORDER BY last_at DESC LIMIT 200""",
        {"s": str(site_id) if site_id else None})
    out = []
    for r in rows:
        d, who = r["detail"] if isinstance(r["detail"], dict) else {}, _name(tx, r["site_id"], r["client"])
        if r["kind"] == "scan":
            kind, sev, subj = "flow_scan", "critical", r["client"]
            text = f"{who} zkouší {d.get('ports', '?')} různých portů na {d.get('peers', '?')} adresách – vypadá to na skenování portů"
        elif r["kind"] == "sweep":
            kind, sev, subj = "flow_scan", "critical", f"{r['client']} :{r['port']}"
            text = f"{who} zkouší port {r['port']} na {d.get('peers', '?')} adresách – vypadá to na procházení sítě"
        else:
            kind, sev, subj = "flow_brute", "warning", f"{r['client']} {r['peer']} :{r['port']}"
            text = (f"{r['peer']} se opakovaně připojuje na {d.get('service', r['port'])} klienta {who} "
                    f"({d.get('flows', '?')} spojení za 5 minut) – vypadá to na hádání hesla")
        out.append({"tenant_id": r["tenant_id"], "site_id": r["site_id"], "device_id": r["device_id"], "kind": kind,
                    "severity": sev, "subject": subj, "client": r["client"], "text": text, "at": r["last_at"]})
    return out


def _group_rule(tx: Tx, site_id: Any) -> list[dict]:
    rows = tx.fetchall(
        f"""SELECT f.tenant_id, f.site_id, min(f.device_id::text) AS device_id, host(f.client) AS client, g.name AS grp,
                   sum(f.bytes_up + f.bytes_down) AS bytes, max(f.hour) AS at,
                   (array_agg(host(f.peer) ORDER BY f.bytes_up + f.bytes_down DESC))[1] AS top
            FROM grp g JOIN grp_member m ON m.grp_id = g.id AND m.kind = 'client'
                 JOIN client c ON c.tenant_id = g.tenant_id AND c.mac = m.ref AND c.ip IS NOT NULL
                      AND (g.site_id IS NULL OR g.site_id = c.site_id)
                 JOIN flow_hourly f ON f.site_id = c.site_id AND host(f.client) = c.ip
            WHERE g.rule = 'no_internet' AND f.hour > now() - interval '2 hours' AND NOT {_PRIVATE}
              AND NOT (f.port IN (53, 123, 853))
              AND (%(s)s::uuid IS NULL OR f.site_id = %(s)s::uuid)
            GROUP BY f.tenant_id, f.site_id, f.client, g.name
            HAVING sum(f.bytes_up + f.bytes_down) >= %(min)s ORDER BY 6 DESC LIMIT 200""",
        {"s": str(site_id) if site_id else None, "min": RULE_MIN_BYTES})
    return [{"tenant_id": r["tenant_id"], "site_id": r["site_id"], "device_id": r["device_id"], "kind": "flow_group",
             "severity": "warning", "subject": f"{r['client']} {r['grp']}"[:200], "client": r["client"], "at": r["at"],
             "text": f"{_name(tx, r['site_id'], r['client'])} ze skupiny {r['grp']} mluví do internetu "
                     f"({_gb(int(r['bytes']))} za poslední 2 hodiny, nejvíc na {r['top']}) – skupina to mít nemá"} for r in rows]


def _volume_rows(tx: Tx, site_id: Any) -> list[dict]:
    rows = tx.fetchall(
        """WITH d AS (
               SELECT tenant_id, site_id, client, min(device_id::text) AS device_id,
                      sum(bytes_up) FILTER (WHERE hour > now() - interval '24 hours') AS today,
                      sum(bytes_up) FILTER (WHERE hour <= now() - interval '24 hours') AS before,
                      count(DISTINCT date_trunc('day', hour)) FILTER (WHERE hour <= now() - interval '24 hours') AS days
               FROM flow_hourly WHERE hour > now() - interval '8 days' AND client <> '0.0.0.0'::inet
                 AND (%(s)s::uuid IS NULL OR site_id = %(s)s::uuid)
               GROUP BY tenant_id, site_id, client)
           SELECT d.tenant_id, d.site_id, d.device_id, host(d.client) AS client, d.today, (d.before / d.days)::bigint AS usual,
                  s.flow_watch AS conf
           FROM d JOIN site s ON s.id = d.site_id WHERE d.days >= %(days)s AND d.today > 2 * (d.before / d.days)
           ORDER BY d.today DESC LIMIT 500""",
        {"s": str(site_id) if site_id else None, "days": VOLUME_MIN_DAYS})
    keep = []
    for r in rows:
        c = settings(r["conf"])
        if c["volume"] and int(r["today"]) > c["volume_times"] * int(r["usual"]) \
                and int(r["today"]) - int(r["usual"]) >= c["volume_extra_mb"] * 1_000_000:
            keep.append(r)
    rows = keep[:100]
    return [{"tenant_id": r["tenant_id"], "site_id": r["site_id"], "device_id": r["device_id"], "kind": "flow_volume",
             "severity": "warning", "subject": r["client"], "client": r["client"], "at": None,
             "text": f"{_name(tx, r['site_id'], r['client'])} odeslal za 24 hodin {_gb(int(r['today']))}, "
                     f"obvykle {_gb(int(r['usual']))} za den"} for r in rows]


def site_findings(tx: Tx, site_id: Any) -> list[dict]:
    """Current site findings for the traffic overview: [{kind, severity, client, text, at}]."""
    items = _collector(tx, site_id) + _group_rule(tx, site_id) + _volume_rows(tx, site_id)
    order = {"critical": 0, "warning": 1, "info": 2}
    items.sort(key=lambda f: order.get(f["severity"], 3))
    return [{"kind": f["kind"], "severity": f["severity"], "client": f["client"], "text": f["text"], "at": f["at"]} for f in items]


def alerts(tx: Tx) -> list[dict]:
    """Findings of all sites as alerts on the gateway: [{tenant_id, device_id, kind, subject, severity, message}].
    Unusual volume is recomputed once per 10 minutes (it walks a week of sums)."""
    global _volume
    if time.monotonic() - _volume[0] > VOLUME_CACHE_S or not _volume[0]:
        _volume = (time.monotonic(), _volume_rows(tx, None))
    return [{"tenant_id": f["tenant_id"], "device_id": f["device_id"], "kind": f["kind"], "subject": f["subject"],
             "severity": f["severity"], "message": f["text"][0].upper() + f["text"][1:]}
            for f in _collector(tx, None) + _group_rule(tx, None) + _volume[1]]
