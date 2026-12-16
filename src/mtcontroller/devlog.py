"""Logs from devices: RouterOS sends syslog (UDP) over the tunnel to the controller, the mtc-syslog service
(`python3 -m mtcontroller.devlog`) stores them with the device.

- Enabled per device: off | errors (critical, error, warning) | info (+ info without debug).
  On the device only the `/system logging action` "mtc" and rules with this action – nothing else changes.
- Source = the device's tunnel IP (src-address in the action); other addresses are dropped.
- Safeguard: more than syslog.max_lines_per_minute lines per minute from a device are dropped and counted.
- Volume per day (lines, bytes, dropped) – how much data the logs cost.
- Optional forwarding to a SIEM (syslog.forward) with the device identity.
"""

from __future__ import annotations

import asyncio
import logging
import re
import socket
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .config import Settings
from .db import Database, Tx, operator_scope, tenant_scope
from .routeros import q
from .services import NotFound, ServiceError, _s, audit, enqueue

log = logging.getLogger("mtc.devlog")

LEVELS = ("off", "errors", "info")
LEVEL_TOPICS = {"errors": ["critical", "error", "warning"], "info": ["critical", "error", "warning", "info,!debug"]}
ACTION = "mtc"
# estimate on the wire: UDP/IP + SSTP/TLS overhead per line
WIRE_OVERHEAD = 90
_PRI = re.compile(rb"^<(\d{1,3})>")
_BSD_TS = re.compile(r"^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ")
_TOPICS = re.compile(r"^([a-z0-9-]+(?:,[a-z0-9-]+)+) (.*)$", re.S)  # RouterOS: always topic,severity
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def config_body(level: str, controller_ip: str, port: int, src_ip: str | None, wifi: bool = False) -> str:
    """Script for the device: action "mtc" (remote syslog to the controller over the tunnel) and rules by level.
    wifi = plus Wi-Fi client events (topic wireless: connect, disconnect with reason, roaming)."""
    if level not in LEVELS:
        raise ValueError("úroveň logů: off | errors | info")
    if wifi and level == "off":
        level = "errors"  # Wi-Fi events need the mtc action
    lines = [f"/system logging remove [find action={q(ACTION)}]",
             f":do {{ /system logging action remove [find name={q(ACTION)}] }} on-error={{}}"]
    if level != "off":
        src = f" src-address={src_ip}" if src_ip else ""
        lines.append(f"/system logging action add name={q(ACTION)} target=remote remote={controller_ip} "
                     f"remote-port={int(port)}{src}")
        for t in LEVEL_TOPICS[level]:
            lines.append(f"/system logging add topics={q(t)} action={q(ACTION)}")
        if wifi and level != "info":
            lines.append(f"/system logging add topics={q('wireless,!debug')} action={q(ACTION)}")
    return "\n".join(lines) + "\n"


def parse(data: bytes) -> tuple[int, str, str]:
    """(severity 0–7, topics, message) from one RouterOS syslog datagram (BSD and without a header)."""
    sev = 6
    m = _PRI.match(data)
    if m:
        sev = int(m.group(1)) & 7
        data = data[m.end():]
    text = _CTRL.sub(" ", data.decode("utf-8", "replace")).strip()
    if _BSD_TS.match(text):
        text = text[16:]
        # BSD header: "Oct 19 20:53:00 host topics message" – skip the host only when topics follow it
        parts = text.split(" ", 1)
        if len(parts) == 2 and _TOPICS.match(parts[1]):
            text = parts[1]
    topics = ""
    t = _TOPICS.match(text)
    if t and (":" not in t.group(1)) and len(t.group(1)) <= 100:
        topics, text = t.group(1), t.group(2)
    return sev, topics, text[:1000]


def set_level(db: Database, settings: Settings, tenant_id: Any, device_id: Any, level: str | None, user_id: Any = None,
              ip: str | None = None, wifi: bool | None = None) -> dict:
    """Log level and/or Wi-Fi client events (None = unchanged)."""
    with tenant_scope(db, tenant_id) as tx:
        d = tx.fetchone("SELECT state, syslog_level, syslog_wifi, host(tunnel_ip) AS tip FROM device WHERE id = %(d)s",
                        {"d": str(device_id)})
        if not d:
            raise NotFound("zařízení neexistuje")
        level = d["syslog_level"] if level is None else level
        wifi = d["syslog_wifi"] if wifi is None else wifi
        if level not in LEVELS:
            raise ServiceError("úroveň logů: off | errors | info")
        if d["state"] not in ("adopted", "offline", "provisioning"):
            raise ServiceError("logy lze nastavit jen spravovanému zařízení")
        tx.execute("""UPDATE device_command SET status = 'cancelled', finished_at = now() WHERE device_id = %(d)s
                      AND kind = 'syslog' AND status = 'queued'""", {"d": str(device_id)})
        tx.execute("UPDATE device SET syslog_level = %(l)s, syslog_wifi = %(w)s WHERE id = %(d)s",
                   {"l": level, "w": bool(wifi), "d": str(device_id)})
        cid = enqueue(tx, tenant_id, device_id, "syslog", {"level": level, "wifi": bool(wifi)}, user_id)
        audit(tx, "device.syslog", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              before={"level": d["syslog_level"], "wifi": d["syslog_wifi"]},
              after={"level": level, "wifi": bool(wifi), "command_id": cid}, ip=ip)
    return {"level": level, "wifi": bool(wifi), "command_id": cid}


def render(settings: Settings, cmd: dict, dev: dict) -> str:
    """Target = the concentrator's tunnel address (the device does not see the controller IP); the concentrator dst-nats it
    to the controller and the source (the device's tunnel IP) stays – the log is assigned by it."""
    from .ipam import concentrator_address

    # local mode: without a tunnel straight to the controller's LAN address
    dst = settings.tunnel.controller_ip if settings.tunnel.local else str(concentrator_address(settings.tunnel.pool))
    return config_body(str(cmd["params"].get("level") or "off"), dst,
                       settings.syslog.port, dev.get("tunnel_ip"), bool(cmd["params"].get("wifi")))


def query(tx: Tx, device_id: Any, text: str = "", min_severity: int = 7, limit: int = 300,
          before_id: int | None = None) -> list[dict]:
    """Device logs from the newest; the text searches topics and the message."""
    like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" if text else None
    return tx.fetchall(
        """SELECT id, at, severity, topics, message FROM device_log
           WHERE device_id = %(d)s AND severity <= %(s)s
             AND (%(b)s::bigint IS NULL OR id < %(b)s::bigint)
             AND (%(l)s::text IS NULL OR message ILIKE %(l)s::text OR topics ILIKE %(l)s::text)
           ORDER BY id DESC LIMIT %(n)s""",
        {"d": str(device_id), "s": int(min_severity), "b": before_id, "l": like, "n": int(limit)})


# --- logs of the whole site (Logs and diagnostics section) -------------------------------------------------------------

# topic from RouterOS topics and the text: login, interfaces and links, DHCP, Wi-Fi, firewall, system
GROUP_SQL = """CASE
  WHEN l.topics ~ '(^|,)account(,|$)' OR l.message ~* '(login failure|logged in|logged out)' THEN 'login'
  WHEN l.topics ~ '(^|,)(wireless|wifi|caps|capsman)(,|$)' THEN 'wifi'
  WHEN l.topics ~ '(^|,)dhcp(,|$)' THEN 'dhcp'
  WHEN l.topics ~ '(^|,)firewall(,|$)' THEN 'firewall'
  WHEN l.topics ~ '(^|,)(interface|pppoe|ppp|l2tp|sstp|ovpn|pptp|bridge|stp|lte|bonding|vrrp|ospf|bgp|route)(,|$)'
       OR l.message ~* 'link (up|down)' THEN 'iface'
  ELSE 'system' END"""
LEVEL_SQL = "CASE WHEN l.severity <= 3 THEN 'err' WHEN l.severity = 4 THEN 'warn' ELSE 'info' END"
GROUPS = ("login", "iface", "dhcp", "wifi", "firewall", "system")
LEVEL_NAMES = ("err", "warn", "info")


def _csv(v: Any, allowed: tuple | None = None, limit: int = 50) -> str | None:
    items = [x.strip() for x in str(v or "").split(",") if x.strip()][:limit]
    if allowed is not None:
        items = [x for x in items if x in allowed]
    return ",".join(items) or None


def site_query(tx: Tx, site_id: Any, *, devices: Any = None, text: str = "", levels: Any = None, groups: Any = None,
               until: datetime | None = None, before_id: int | None = None, limit: int = 300, facet_hours: int = 24) -> dict:
    """Logs of all site devices from the newest (up to `until`) with filters; counts for the filters over `facet_hours`
    before `until` (only with a text filter, so it shows how much of what there is)."""
    like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" if text else None
    args = {"s": str(site_id), "dev": _csv(devices), "lv": _csv(levels, LEVEL_NAMES), "gr": _csv(groups, GROUPS),
            "l": like, "u": until, "b": before_id, "n": int(limit), "fh": int(facet_hours)}
    base = f"""FROM device_log l JOIN device d ON d.id = l.device_id
               WHERE d.site_id = %(s)s AND (%(u)s::timestamptz IS NULL OR l.at <= %(u)s::timestamptz)
                 AND (%(l)s::text IS NULL OR l.message ILIKE %(l)s::text OR l.topics ILIKE %(l)s::text)"""
    rows = tx.fetchall(
        f"""SELECT l.id, l.at, l.severity, l.topics, l.message, l.device_id, coalesce(d.identity, d.serial) AS device,
                   {LEVEL_SQL} AS level, {GROUP_SQL} AS grp
            {base}
              AND (%(dev)s::text IS NULL OR l.device_id::text = ANY(string_to_array(%(dev)s::text, ',')))
              AND (%(lv)s::text IS NULL OR ({LEVEL_SQL}) = ANY(string_to_array(%(lv)s::text, ',')))
              AND (%(gr)s::text IS NULL OR ({GROUP_SQL}) = ANY(string_to_array(%(gr)s::text, ',')))
              AND (%(b)s::bigint IS NULL OR (l.at, l.id) < (SELECT x.at, x.id FROM device_log x WHERE x.id = %(b)s::bigint))
            ORDER BY l.at DESC, l.id DESC LIMIT %(n)s""", args)
    facets = tx.fetchall(
        f"""SELECT l.device_id::text AS device_id, {LEVEL_SQL} AS level, {GROUP_SQL} AS grp, count(*) AS n
            {base} AND l.at > coalesce(%(u)s::timestamptz, now()) - make_interval(hours => %(fh)s)
            GROUP BY 1, 2, 3""", args)
    out: dict[str, dict[str, int]] = {"device": {}, "level": {}, "grp": {}}
    for f in facets:
        for k, col in (("device", "device_id"), ("level", "level"), ("grp", "grp")):
            out[k][f[col]] = out[k].get(f[col], 0) + int(f["n"])
    return {"logs": rows, "facets": out}


def site_axis(tx: Tx, site_id: Any, hours: int = 24, back: int = 0, limit: int = 500) -> dict:
    """Events for the timeline: errors and warnings over `hours` hours, `back` hours back from now."""
    rows = tx.fetchall(
        f"""SELECT l.at, l.severity, l.message, coalesce(d.identity, d.serial) AS device
            FROM device_log l JOIN device d ON d.id = l.device_id
            WHERE d.site_id = %(s)s AND l.severity <= 4
              AND l.at <= now() - make_interval(hours => %(b)s) AND l.at > now() - make_interval(hours => %(b)s + %(h)s)
            ORDER BY l.at DESC LIMIT %(n)s""", {"s": str(site_id), "b": int(back), "h": int(hours), "n": int(limit)})
    total = tx.fetchone(
        """SELECT count(*) AS n FROM device_log l JOIN device d ON d.id = l.device_id
           WHERE d.site_id = %(s)s AND l.at <= now() - make_interval(hours => %(b)s)
             AND l.at > now() - make_interval(hours => %(b)s + %(h)s)""", {"s": str(site_id), "b": int(back), "h": int(hours)})
    return {"events": [{"at": r["at"].isoformat(), "sev": "critical" if r["severity"] <= 3 else "warning",
                        "device": r["device"], "text": r["message"][:200]} for r in rows], "total": int(total["n"])}


def volume(tx: Tx, device_id: Any, days: int = 7) -> dict:
    rows = tx.fetchall(
        """SELECT day::text AS day, lines, bytes, dropped FROM device_log_day WHERE device_id = %(d)s
           AND day > current_date - %(n)s::int ORDER BY day""", {"d": str(device_id), "n": int(days)})
    n = len(rows) or 1
    total = sum(r["bytes"] + r["lines"] * WIRE_OVERHEAD for r in rows)
    return {"days": rows, "avg_bytes_per_day": round(total / n), "avg_lines_per_day": round(sum(r["lines"] for r in rows) / n),
            "dropped": sum(r["dropped"] for r in rows)}


def retention(db: Database, days: int) -> int:
    with operator_scope(db) as tx:
        r = tx.fetchone("""WITH d AS (DELETE FROM device_log WHERE at < now() - make_interval(days => %(n)s::int)
                           RETURNING 1) SELECT count(*) AS n FROM d""", {"n": int(days)})
        tx.execute("DELETE FROM device_log_day WHERE day < current_date - 400")
        tx.execute("DELETE FROM wifi_event WHERE at < now() - make_interval(days => %(n)s::int)", {"n": int(days)})
        tx.execute("DELETE FROM wifi_sample WHERE at < now() - make_interval(days => %(n)s::int)", {"n": min(int(days), 7)})
    return r["n"]


# --- receiving ---------------------------------------------------------------------------------------

class Collector:
    """Datagrams → buffer → writes per tenant. The source is verified against the devices' tunnel IPs."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db, self.settings = db, settings
        self.devices: dict[str, dict] = {}
        self.loaded = 0.0
        self.buf: list[tuple] = []
        self.wifi: list[tuple] = []   # (tenant, site, device, time, event)
        self.rate: dict[str, list] = defaultdict(lambda: [0, 0])   # device → [minute, count]
        self.stats: dict[tuple, list] = defaultdict(lambda: [0, 0, 0])  # (tenant, device, day) → [lines, bytes, dropped]
        self.fwd = None
        if settings.syslog.forward:
            host, _, port = settings.syslog.forward.rpartition(":")
            self.fwd = (host.strip("[]"), int(port))
            self.fwd_sock = socket.socket(socket.AF_INET6 if ":" in host.strip("[]") else socket.AF_INET, socket.SOCK_DGRAM)

    def refresh(self, force: bool = False) -> None:
        if not force and time.monotonic() - self.loaded < 60:
            return
        with operator_scope(self.db) as tx:
            rows = tx.fetchall("""SELECT id, tenant_id, site_id, identity, serial, host(tunnel_ip) AS ip FROM device
                                  WHERE tunnel_ip IS NOT NULL AND (syslog_level <> 'off' OR syslog_wifi) AND state <> 'removed'""")
        self.devices = {r["ip"]: {"id": str(r["id"]), "tenant": str(r["tenant_id"]), "name": r["identity"] or r["serial"],
                                  "site": str(r["site_id"]) if r["site_id"] else None} for r in rows}
        self.loaded = time.monotonic()

    def receive(self, data: bytes, addr: str, now: float | None = None) -> bool:
        now = now or time.time()
        d = self.devices.get(addr)
        if not d:
            return False
        day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        st = self.stats[(d["tenant"], d["id"], day)]
        minute = int(now // 60)
        r = self.rate[d["id"]]
        if r[0] != minute:
            r[0], r[1] = minute, 0
        r[1] += 1
        if r[1] > self.settings.syslog.max_lines_per_minute:
            st[2] += 1
            return False
        sev, topics, msg = parse(data[:2048])
        st[0] += 1
        st[1] += len(data)
        at = datetime.fromtimestamp(now, timezone.utc)
        self.buf.append((d["tenant"], d["id"], at, sev, topics, msg))
        if "wireless" in topics.split(",") or "wifi" in topics.split(","):
            from .wifidiag import parse_event

            ev = parse_event(msg)
            if ev:
                self.wifi.append((d["tenant"], d.get("site"), d["id"], at, ev))
        if self.fwd:
            try:
                self.fwd_sock.sendto(f"<{8 + sev}>{d['name']} {topics} {msg}".encode()[:2048], self.fwd)
            except OSError:
                pass
        return True

    def flush(self) -> int:
        buf, self.buf = self.buf, []
        wifi, self.wifi = self.wifi, []
        wifi_by: dict[str, list] = defaultdict(list)
        for w in wifi:
            wifi_by[w[0]].append(w)
        stats, self.stats = self.stats, defaultdict(lambda: [0, 0, 0])
        by_tenant: dict[str, list] = defaultdict(list)
        for row in buf:
            by_tenant[row[0]].append(row)
        tenants = set(by_tenant) | {k[0] for k in stats} | set(wifi_by)
        for t in tenants:
            with tenant_scope(self.db, t) as tx:
                for _t, did, at, sev, topics, msg in by_tenant.get(t, []):
                    tx.execute("""INSERT INTO device_log (tenant_id, device_id, at, severity, topics, message)
                                  VALUES (%(t)s, %(d)s, %(a)s, %(s)s, %(tp)s, %(m)s)""",
                               {"t": t, "d": did, "a": at, "s": sev, "tp": topics, "m": msg})
                for _t, site, did, at, ev in wifi_by.get(t, []):
                    tx.execute("""INSERT INTO wifi_event (tenant_id, site_id, device_id, mac, at, kind, iface, signal, ft, reason)
                                  VALUES (%(t)s, %(s)s, %(d)s, %(m)s, %(a)s, %(k)s, %(i)s, %(sg)s, %(ft)s, %(r)s)""",
                               {"t": t, "s": site, "d": did, "m": ev["mac"], "a": at, "k": ev["kind"], "i": ev["iface"],
                                "sg": ev["signal"], "ft": ev["ft"], "r": ev["reason"]})
                for (tt, did, day), (lines, nbytes, dropped) in stats.items():
                    if tt != t:
                        continue
                    tx.execute("""INSERT INTO device_log_day (tenant_id, device_id, day, lines, bytes, dropped)
                                  VALUES (%(t)s, %(d)s, %(day)s::date, %(l)s, %(b)s, %(x)s)
                                  ON CONFLICT (device_id, day) DO UPDATE SET lines = device_log_day.lines + EXCLUDED.lines,
                                      bytes = device_log_day.bytes + EXCLUDED.bytes,
                                      dropped = device_log_day.dropped + EXCLUDED.dropped""",
                               {"t": t, "d": did, "day": day, "l": lines, "b": nbytes, "x": dropped})
        return len(buf)


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, col: Collector) -> None:
        self.col = col

    def datagram_received(self, data: bytes, addr) -> None:
        self.col.receive(data, addr[0])


class _FlowProto(asyncio.DatagramProtocol):
    def __init__(self, col) -> None:
        self.col = col

    def datagram_received(self, data: bytes, addr) -> None:
        self.col.receive(data, addr[0])


async def serve(db: Database, settings: Settings) -> None:
    col = Collector(db, settings)
    col.refresh(force=True)
    host = settings.syslog.listen or settings.tunnel.controller_ip
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: _Proto(col), local_addr=(host, settings.syslog.port))
    log.info("syslog listening on %s:%d", host, settings.syslog.port)
    # flows from gateways (NetFlow v9 / IPFIX) are received by the same service; when the port cannot be opened, logs keep running
    from . import flow

    fcol = flow.Collector(db, settings)
    ftransport = None
    try:
        fcol.refresh(force=True)
        fhost = settings.flow.listen or settings.tunnel.controller_ip
        ftransport, _ = await loop.create_datagram_endpoint(lambda: _FlowProto(fcol), local_addr=(fhost, settings.flow.port))
        log.info("netflow listening on %s:%d", fhost, settings.flow.port)
    except Exception:
        log.exception("could not start the netflow receiver")
    last_ret = 0.0
    try:
        while True:
            await asyncio.sleep(2)
            try:
                col.refresh()
                col.flush()
                if time.monotonic() - last_ret > 3600:
                    n = retention(db, settings.syslog.retention_days)
                    last_ret = time.monotonic()
                    if n:
                        log.info("deleted %d old log entries", n)
                    if ftransport:
                        flow.compact(db, settings.flow.max_rows_per_hour)
                        flow.retention(db, settings.flow.retention_days)
            except Exception:
                log.exception("writing logs failed")
            if ftransport:
                try:
                    fcol.refresh()
                    if fcol.due():
                        fcol.flush()
                except Exception:
                    log.exception("writing flows failed")
    finally:
        transport.close()
        if ftransport:
            ftransport.close()


def main() -> None:
    from .config import get_settings
    from .db import get_db

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    from . import regional

    s = get_settings()
    regional.apply(s)
    asyncio.run(serve(get_db(), s))


if __name__ == "__main__":
    main()
