"""Traffic on site ports (Traffic section): for the selected devices and time slice every physical port with its
role, VLAN, link speed, volume, peak, utilization, errors and a small chart; plus a traffic series of the "edges"
(gateway WAN, otherwise uplinks of the selected devices) so traffic through two switches is not counted twice.

Everything is read-only – interface counters (`interface_sample` per 5 minutes, older `interface_hourly`),
the inventory and the client table.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from . import inventory, portview
from .dhcpguard import _wan_ifaces
from .infra import _wans
from .ports import port_info
from .services import ServiceError

PHYS_RE = re.compile(r"^(ether|sfp|combo|qsfp)")
FINE_HOURS = 48          # until when 5-min samples exist (interface_sample) – an older slice comes from hourly aggregates
MAX_DAYS = 400
SPARK_BINS = 24
SERIES_BINS = 288        # edge series points (5 min over 24 h)

# port role: wan (gateway internet), uplink (towards the gateway), infra (to another switch/router), ap, client, none
DOWN_RX = {"wan", "uplink"}   # there the download flows into the port (rx); elsewhere out to the connected one (tx)


def _rate_bps(rate: Any) -> int | None:
    """'1Gbps' / '100Mbps' / '2.5Gbps' / '10G' → bit/s."""
    m = re.match(r"^\s*([\d.]+)\s*([GMK])", str(rate or ""), re.I)
    if not m:
        return None
    try:
        v = float(m.group(1))
    except ValueError:
        return None
    return int(v * {"G": 1e9, "M": 1e6, "K": 1e3}[m.group(2).upper()])


def window(start: Any, end: Any) -> tuple[datetime, datetime]:
    """A slice from the timeline; without it the last 24 h. The end at most now, the length at most MAX_DAYS."""
    def p(v: Any) -> datetime | None:
        if not v:
            return None
        try:
            t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        except ValueError:
            raise ServiceError("neplatný čas úseku") from None
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)

    now = datetime.now(timezone.utc)
    b = min(p(end) or now, now)
    a = p(start) or b - timedelta(hours=24)
    if a >= b:
        raise ServiceError("úsek končí dřív, než začíná")
    if b - a > timedelta(days=MAX_DAYS):
        a = b - timedelta(days=MAX_DAYS)
    return a, b


def port_role(name: str, p: dict, conn: dict | None, wans: set[str]) -> str:
    if name in wans:
        return "wan"
    if p.get("stp_role") == "root-port" or (not p.get("stp_role") and conn and conn.get("managed") and conn.get("kind") == "router"):
        return "uplink"
    if not conn:
        return "none"
    if conn.get("source") == "neighbor" and conn.get("kind") in ("switch", "router"):
        return "infra"
    if conn.get("kind") == "ap":
        return "ap"
    return "client"


def _vlans(p: dict) -> dict:
    tagged = sorted({int(v) for v in p.get("tagged") or [] if str(v).isdigit()})
    pvid = int(p["pvid"]) if str(p.get("pvid") or "").isdigit() else None
    return {"pvid": pvid, "tagged": tagged}


# --- counters ------------------------------------------------------------------------------------

FINE_SQL = """
WITH s AS (
  SELECT device_id::text AS dev, name, at,
         rx_bytes - lag(rx_bytes) OVER w AS drx, tx_bytes - lag(tx_bytes) OVER w AS dtx,
         (rx_errors - lag(rx_errors) OVER w) + (tx_errors - lag(tx_errors) OVER w) AS derr,
         (rx_drops - lag(rx_drops) OVER w) + (tx_drops - lag(tx_drops) OVER w) AS ddrop,
         extract(epoch FROM at - lag(at) OVER w)::float AS secs
  FROM interface_sample
  WHERE device_id = ANY(string_to_array(%(ds)s, ',')::uuid[]) AND name ~ %(re)s
    AND at > %(a)s::timestamptz - interval '20 minutes' AND at <= %(b)s::timestamptz
  WINDOW w AS (PARTITION BY device_id, name ORDER BY at)
), v AS (
  SELECT dev, name, at, drx, dtx, drx * 8 / secs AS rx, dtx * 8 / secs AS tx, derr, ddrop,
         least(%(n)s - 1, floor(extract(epoch FROM at - %(a)s::timestamptz) / %(bin)s))::int AS bin
  FROM s WHERE at > %(a)s::timestamptz AND secs > 0 AND secs < 3600 AND drx >= 0 AND dtx >= 0
)
SELECT dev, name, bin, sum(drx)::bigint AS rx_bytes, sum(dtx)::bigint AS tx_bytes,
       max(rx)::bigint AS rx_max, max(tx)::bigint AS tx_max,
       sum(greatest(coalesce(derr, 0), 0))::bigint AS errors, sum(greatest(coalesce(ddrop, 0), 0))::bigint AS drops
FROM v GROUP BY dev, name, bin
"""

HOURLY_SQL = """
SELECT device_id::text AS dev, name,
       least(%(n)s - 1, floor(extract(epoch FROM hour - %(a)s::timestamptz) / %(bin)s))::int AS bin,
       sum(rx_bps_avg::numeric * 3600 / 8)::bigint AS rx_bytes, sum(tx_bps_avg::numeric * 3600 / 8)::bigint AS tx_bytes,
       max(rx_bps_max)::bigint AS rx_max, max(tx_bps_max)::bigint AS tx_max,
       sum(coalesce(rx_errors, 0) + coalesce(tx_errors, 0))::bigint AS errors,
       sum(coalesce(rx_drops, 0) + coalesce(tx_drops, 0))::bigint AS drops
FROM interface_hourly
WHERE device_id = ANY(string_to_array(%(ds)s, ',')::uuid[]) AND name ~ %(re)s
  AND hour >= date_trunc('hour', %(a)s::timestamptz) AND hour < %(b)s::timestamptz
GROUP BY dev, name, bin
"""


def counters(tx, devs: list[str], a: datetime, b: datetime, bins: int) -> tuple[list[dict], str, float]:
    """Rows (dev, name, bin, bytes, peaks, errors) in `bins` parts of the slice; fine from 5-min samples when possible.
    Also returns the part length in seconds (at least 5 min, an hour from hourly aggregates)."""
    fine = a > datetime.now(timezone.utc) - timedelta(hours=FINE_HOURS)
    span = (b - a).total_seconds()
    step = max(300.0 if fine else 3600.0, span / bins)
    n = int(min(bins, max(1, -(-span // step))))
    rows = tx.fetchall(FINE_SQL if fine else HOURLY_SQL,
                       {"ds": ",".join(devs), "re": PHYS_RE.pattern, "a": a, "b": b, "n": n, "bin": step})
    return rows, ("5m" if fine else "1h"), step


# --- lokalita ----------------------------------------------------------------------------------

def _devices(tx, site_id: Any, only: list[str] | None) -> list[dict]:
    rows = tx.fetchall(
        """SELECT id::text AS id, coalesce(nullif(identity, ''), serial) AS name, model, role::text AS role,
                  (managed_at IS NOT NULL) AS managed, state::text AS state
           FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY role = 'gateway' DESC, name""",
        {"s": str(site_id)})
    if only:
        want = set(only)
        rows = [r for r in rows if r["id"] in want]
    return rows


def site_ports(tx, site_id: Any, start: Any = None, end: Any = None, only: list[str] | None = None) -> dict:
    """Ports of the selected site devices (no selection = all) for the slice; the edge series and sums."""
    a, b = window(start, end)
    all_devs = _devices(tx, site_id, None)
    devs = [d for d in all_devs if not only or d["id"] in set(only)]
    managed = portview.managed_roles(tx)
    meta: dict[tuple[str, str], dict] = {}
    for d in devs:
        inv = inventory.load(tx, d["id"])
        info = port_info(inv)
        conn = portview.connected(inv, portview.recent_clients(tx, d["id"]), managed)
        wans = _wan_ifaces(inv) | {str(p) for w in _wans(inv) for p in (w.get("port") or [])}
        for i in inv.get("interfaces") or []:
            if not isinstance(i, dict) or i.get("dynamic") == "true":
                continue
            name = str(i.get("name") or "")
            if not PHYS_RE.match(name):
                continue
            p = info.get(name) or {}
            c = conn.get(name)
            meta[(d["id"], name)] = {
                "device_id": d["id"], "device": d["name"], "port": name, "comment": i.get("comment") or None,
                "running": i.get("running") == "true", "disabled": i.get("disabled") == "true",
                "rate": p.get("rate"), "speed": _rate_bps(p.get("rate")), "full_duplex": p.get("full_duplex"),
                "role": port_role(name, p, c, wans), **_vlans(p),
                "connected": {k: c.get(k) for k in ("name", "kind", "mac", "ip", "managed", "count")} if c else None,
            }
    rows, res, _step = counters(tx, [d["id"] for d in devs], a, b, SPARK_BINS) if devs else ([], "5m", 0.0)
    agg: dict[tuple[str, str], dict] = {}
    for r in rows:
        k = (r["dev"], r["name"])
        if k not in meta:
            continue
        m = meta[k]
        g = agg.setdefault(k, {"rx_bytes": 0, "tx_bytes": 0, "rx_max": 0, "tx_max": 0, "errors": 0, "drops": 0,
                               "spark": [0] * SPARK_BINS})
        for f in ("rx_bytes", "tx_bytes", "errors", "drops"):
            g[f] += int(r[f] or 0)
        g["rx_max"] = max(g["rx_max"], int(r["rx_max"] or 0))
        g["tx_max"] = max(g["tx_max"], int(r["tx_max"] or 0))
        if 0 <= r["bin"] < SPARK_BINS:
            g["spark"][r["bin"]] = max(g["spark"][r["bin"]], int(r["rx_max"] or 0), int(r["tx_max"] or 0))
    ports = []
    for k, m in meta.items():
        g = agg.get(k) or {"rx_bytes": 0, "tx_bytes": 0, "rx_max": 0, "tx_max": 0, "errors": 0, "drops": 0, "spark": []}
        rx_down = m["role"] in DOWN_RX
        down, up = (g["rx_bytes"], g["tx_bytes"]) if rx_down else (g["tx_bytes"], g["rx_bytes"])
        dpk, upk = (g["rx_max"], g["tx_max"]) if rx_down else (g["tx_max"], g["rx_max"])
        util = round(100 * max(dpk, upk) / m["speed"]) if m["speed"] else None
        ports.append({**m, "down_bytes": down, "up_bytes": up, "down_peak": dpk, "up_peak": upk,
                      "util": min(util, 100) if util is not None else None, "errors": g["errors"], "drops": g["drops"],
                      "spark": g["spark"]})
    ports.sort(key=lambda p: (-(p["util"] or 0), -(p["down_bytes"] + p["up_bytes"]), p["device"], p["port"]))
    edges = edge_series(tx, devs, meta, a, b)
    sel = [p for p in ports if (p["device_id"], p["port"]) in edges["ports"]]
    from . import flowwatch

    site = tx.fetchone("SELECT flow_watch FROM site WHERE id = %(s)s", {"s": str(site_id)})
    rule = flowwatch.settings(site["flow_watch"] if site else None)
    return {
        "from": a, "to": b, "resolution": res,
        "util_rule": {"enabled": rule["port_util"], "pct": rule["port_util_pct"], "minutes": rule["port_util_min"]},
        "devices": [{**d, "selected": not only or d["id"] in set(only)} for d in all_devs],
        "ports": ports,
        "edges": [{"device_id": dv, "port": pt} for dv, pt in sorted(edges["ports"])],
        "series": edges["series"], "per_device": edges["per_device"],
        "totals": {"down": sum(p["down_bytes"] for p in sel), "up": sum(p["up_bytes"] for p in sel),
                   "peak": max([max(p["down_peak"], p["up_peak"]) for p in sel] or [0]),
                   "hot": sum(1 for p in ports if (p["util"] or 0) >= 70),
                   "errors": sum(1 for p in ports if p["errors"] or p["drops"]),
                   "ports": len(ports), "up_ports": sum(1 for p in ports if p["running"])},
    }


def edge_ports(devs: list[dict], meta: dict[tuple[str, str], dict]) -> set[tuple[str, str]]:
    """Where the traffic of the selected devices enters: the gateway WAN; devices without a selected gateway by their uplink.
    A switch whose parent device is also selected does not count – its traffic is already in the uplink above it."""
    out: set[tuple[str, str]] = set()
    names = {d["name"] for d in devs}
    for d in devs:
        mine = [(k, m) for k, m in meta.items() if k[0] == d["id"]]
        wan = [k for k, m in mine if m["role"] == "wan"]
        if wan:
            out.update(wan)
            continue
        ups = [(k, m) for k, m in mine if m["role"] == "uplink"]
        if ups and not any((m.get("connected") or {}).get("name") in names for _, m in ups):
            out.update(k for k, _ in ups)
    return out


def edge_series(tx, devs: list[dict], meta: dict, a: datetime, b: datetime) -> dict:
    ports = edge_ports(devs, meta)
    if not ports:
        return {"ports": ports, "series": [], "per_device": {}}
    rows, _res, step = counters(tx, sorted({d for d, _ in ports}), a, b, SERIES_BINS)
    tot: dict[int, list[int]] = {}
    per: dict[str, dict[int, list[int]]] = {}
    for r in rows:
        k = (r["dev"], r["name"])
        if k not in ports:
            continue
        rx_down = meta[k]["role"] in DOWN_RX
        # the part average from bytes, not the peak – a sum across ports only makes sense for averages
        dnb, upb = (r["rx_bytes"], r["tx_bytes"]) if rx_down else (r["tx_bytes"], r["rx_bytes"])
        avg = [int((dnb or 0) * 8 / step), int((upb or 0) * 8 / step)]
        for bucket in (tot.setdefault(r["bin"], [0, 0]), per.setdefault(r["dev"], {}).setdefault(r["bin"], [0, 0])):
            bucket[0] += avg[0]
            bucket[1] += avg[1]

    def pts(d: dict[int, list[int]]) -> list[dict]:
        return [{"t": a + timedelta(seconds=step * (i + 0.5)), "down": v[0], "up": v[1]} for i, v in sorted(d.items())]

    return {"ports": ports, "series": pts(tot), "per_device": {k: pts(v) for k, v in per.items()}}


# --- jeden port --------------------------------------------------------------------------------

def port_detail(tx, site_id: Any, device_id: str, port: str, start: Any = None, end: Any = None) -> dict:
    """Port selected in the table: download/upload series in the slice and who loads the port (clients on the port
    with volume from gateway flows, if they are collected)."""
    a, b = window(start, end)
    dev = tx.fetchone("SELECT id::text AS id FROM device WHERE id = %(d)s AND site_id = %(s)s",
                      {"d": device_id, "s": str(site_id)})
    if not dev:
        raise ServiceError("zařízení v lokalitě není")
    inv = inventory.load(tx, device_id)
    p = port_info(inv).get(port) or {}
    conn = portview.connected(inv, portview.recent_clients(tx, device_id), portview.managed_roles(tx)).get(port)
    role = port_role(port, p, conn, _wan_ifaces(inv) | {str(x) for w in _wans(inv) for x in (w.get("port") or [])})
    rows, res, step = counters(tx, [device_id], a, b, SERIES_BINS)
    rx_down = role in DOWN_RX
    series = []
    for r in sorted((r for r in rows if r["name"] == port), key=lambda r: r["bin"]):
        dnb, upb = (r["rx_bytes"], r["tx_bytes"]) if rx_down else (r["tx_bytes"], r["rx_bytes"])
        series.append({"t": a + timedelta(seconds=step * (r["bin"] + 0.5)),
                       "down": int((dnb or 0) * 8 / step), "up": int((upb or 0) * 8 / step)})
    clients = tx.fetchall(
        """SELECT mac, ip, hostname, vlan, last_seen FROM client
           WHERE device_id = %(d)s AND port = %(p)s AND last_seen >= %(a)s::timestamptz
           ORDER BY last_seen DESC LIMIT 200""", {"d": device_id, "p": port, "a": a})
    ips = [c["ip"] for c in clients if c.get("ip")]
    usage: dict[str, dict] = {}
    if ips:
        for r in tx.fetchall(
                """SELECT host(client) AS ip, sum(bytes_down)::bigint AS down, sum(bytes_up)::bigint AS up
                   FROM flow_5min WHERE site_id = %(s)s AND at >= %(a)s::timestamptz AND at < %(b)s::timestamptz
                     AND host(client) = ANY(string_to_array(%(ips)s, ','))
                   GROUP BY 1""", {"s": str(site_id), "a": a, "b": b, "ips": ",".join(ips)}):
            usage[r["ip"]] = r
    for c in clients:
        u = usage.get(c.get("ip") or "")
        c["down"], c["up"] = (int(u["down"]), int(u["up"])) if u else (None, None)
    clients.sort(key=lambda c: (-((c["down"] or 0) + (c["up"] or 0)), c.get("hostname") is None, c.get("mac") or ""))
    return {"device_id": device_id, "port": port, "role": role, "rate": p.get("rate"), "speed": _rate_bps(p.get("rate")),
            "stp_role": p.get("stp_role"), "full_duplex": p.get("full_duplex"), **_vlans(p),
            "connected": conn, "from": a, "to": b, "resolution": res, "series": series,
            "clients": clients, "flows": bool(usage)}


# --- busy port: link utilization above the site threshold for longer than N minutes (alert + Firewall → Security) -----------

UTIL_FLOOR_BPS = 5_000_000       # ports below 5 Mb/s are not even examined (a 10M link would otherwise always need the inventory)
UTIL_FRESH = timedelta(minutes=15)


def _fmt_rate(bps: int) -> str:
    return f"{bps / 1e9:g} Gb/s" if bps >= 1e9 else f"{bps / 1e6:g} Mb/s"


def util_rows(tx, site_id: Any = None) -> list[dict]:
    """Ports continuously above `port_util_pct` % of the link speed for at least `port_util_min` minutes
    (site Traffic monitoring settings). The average of each 5-min sample is taken, not short peaks."""
    from . import flowwatch

    sites = tx.fetchall("""SELECT id::text AS id, flow_watch FROM site
                           WHERE (%(s)s::uuid IS NULL OR id = %(s)s::uuid)""", {"s": str(site_id) if site_id else None})
    conf = {r["id"]: c for r in sites if (c := flowwatch.settings(r["flow_watch"]))["port_util"]}
    if not conf:
        return []
    span = max(c["port_util_min"] for c in conf.values()) + 20
    rows = tx.fetchall(
        """WITH s AS (
             SELECT i.tenant_id, d.site_id::text AS site_id, i.device_id::text AS dev, coalesce(nullif(d.identity, ''), d.serial) AS label,
                    i.name, i.at,
                    greatest(i.rx_bytes - lag(i.rx_bytes) OVER w, i.tx_bytes - lag(i.tx_bytes) OVER w) * 8
                      / nullif(extract(epoch FROM i.at - lag(i.at) OVER w), 0) AS bps,
                    lag(i.at) OVER w AS prev
             FROM interface_sample i JOIN device d ON d.id = i.device_id
             WHERE d.state = 'adopted' AND d.site_id = ANY(string_to_array(%(ss)s, ',')::uuid[])
               AND i.name ~ %(re)s AND i.at > now() - make_interval(mins => %(m)s::int)
             WINDOW w AS (PARTITION BY i.device_id, i.name ORDER BY i.at))
           SELECT tenant_id, site_id, dev, label, name, at, prev, bps::bigint AS bps FROM s
           WHERE prev IS NOT NULL AND bps >= 0 ORDER BY dev, name, at""",
        {"ss": ",".join(conf), "re": PHYS_RE.pattern, "m": span})
    by: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        by.setdefault((r["dev"], r["name"]), []).append(r)
    now = datetime.now(timezone.utc)
    hot = {k: v for k, v in by.items() if v[-1]["bps"] >= UTIL_FLOOR_BPS and now - v[-1]["at"] <= UTIL_FRESH}
    speeds: dict[str, dict] = {}
    out = []
    for (dev, name), samples in sorted(hot.items()):
        if dev not in speeds:
            speeds[dev] = port_info(inventory.load(tx, dev, ["ethernet_monitor", "interfaces"]))
        speed = _rate_bps((speeds[dev].get(name) or {}).get("rate"))
        c = conf.get(samples[-1]["site_id"])
        if not speed or not c:
            continue
        thr = speed * c["port_util_pct"] / 100
        start = None
        for r in reversed(samples):          # continuous stretch above the threshold from the last sample back
            if r["bps"] < thr:
                break
            start = r["prev"]
        if start is None or samples[-1]["at"] - start < timedelta(minutes=c["port_util_min"]):
            continue
        last = samples[-1]
        mins = int((last["at"] - start).total_seconds() // 60)
        pct = min(100, round(100 * last["bps"] / speed))
        out.append({"tenant_id": last["tenant_id"], "site_id": last["site_id"], "device_id": dev, "port": name,
                    "kind": "port_util_high", "severity": "warning", "subject": name, "pct": pct, "minutes": mins,
                    "text": f"{last['label']}: port {name} vytížený na {pct} % linky {_fmt_rate(speed)} už {mins} min "
                            f"(práh {c['port_util_pct']} % déle než {c['port_util_min']} min)"})
    return out


_util_cache: tuple[float, list[dict]] = (0.0, [])
UTIL_CACHE_S = 120


def util_alerts(tx) -> list[dict]:
    """util_rows of all sites for alerts; recomputed at most once per 2 minutes (samples are per 5 minutes)."""
    import time

    global _util_cache
    if not _util_cache[0] or time.monotonic() - _util_cache[0] > UTIL_CACHE_S:
        _util_cache = (time.monotonic(), util_rows(tx))
    return _util_cache[1]
