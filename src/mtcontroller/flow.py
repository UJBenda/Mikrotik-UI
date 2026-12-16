"""Traffic by client: the gateway sends NetFlow v9 / IPFIX (UDP) through the tunnel, the controller composes hourly sums
"local client × peer × protocol × service port" from the flows.

- Enabled per gateway (`device.flow_enabled`): on the device only a target in `/ip traffic-flow target` and
  `enabled=yes`. Foreign targets (the admin's own collector) stay; when disabling, traffic-flow is turned off only when
  there is no other target.
- Source = the device tunnel IP; datagrams from elsewhere are dropped. Receiving runs in the mtc-syslog service (see
  devlog.serve).
- The traffic content is not seen – only who with whom, which protocol and port and how much. Peer names are not resolved.
- The gateway sees only traffic that goes through its CPU: traffic switched by the chip (within one VLAN) is not in the flows.
- Memory and disk: keys are kept in memory until written (every 5 minutes), per gateway and hour at most
  `flow.max_rows_per_hour` rows remain, the rest is summed into the "other" row (peer 0.0.0.0, proto 0, port 0).
"""

from __future__ import annotations

import ipaddress
import logging
import struct
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .config import Settings
from .db import Database, Tx, operator_scope, tenant_scope
from .flowwatch import EPHEMERAL
from .routeros import q
from .services import NotFound, ServiceError, _s, audit, enqueue

log = logging.getLogger("mtc.flow")

FLUSH_SECONDS = 300
FIVE_KEEP_HOURS = 48        # how long five-minute sums are kept (then only hourly)
FIVE_MAX_CLIENTS = 2000     # cap of clients per gateway and five-minute slot; the rest into the 0.0.0.0 row
OTHER = ("0.0.0.0", 0, 0)   # peer, proto, port of the "other" row
MAX_TEMPLATES = 4096
MAX_KEYS = 200_000          # cap of keys in memory between writes (then new keys are summed into "other")

# NetFlow v9 / IPFIX fields we read (others are skipped by the length from the template)
F_BYTES, F_PKTS, F_PROTO, F_SPORT, F_SRC4, F_DPORT, F_DST4 = 1, 2, 4, 7, 8, 11, 12
F_SRC6, F_DST6, F_NAT_SRC4, F_NAT_DST4 = 27, 28, 225, 226
_WANT = {F_BYTES: "bytes", F_PKTS: "pkts", F_PROTO: "proto", F_SPORT: "sport", F_DPORT: "dport",
         F_SRC4: "src", F_DST4: "dst", F_SRC6: "src", F_DST6: "dst", F_NAT_SRC4: "nat_src", F_NAT_DST4: "nat_dst"}
_ADDR = {F_SRC4, F_DST4, F_SRC6, F_DST6, F_NAT_SRC4, F_NAT_DST4}

SERVICES = {(6, 443): "HTTPS", (17, 443): "QUIC", (6, 80): "HTTP", (17, 53): "DNS", (6, 53): "DNS", (6, 853): "DNS-TLS",
            (6, 22): "SSH", (6, 25): "SMTP", (6, 465): "SMTP", (6, 587): "SMTP", (6, 993): "IMAP", (6, 143): "IMAP",
            (6, 995): "POP3", (6, 110): "POP3", (17, 123): "NTP", (6, 3389): "RDP", (17, 3389): "RDP", (6, 445): "SMB",
            (6, 21): "FTP", (17, 500): "IPsec", (17, 4500): "IPsec", (17, 51820): "WireGuard", (17, 1194): "OpenVPN",
            (6, 1194): "OpenVPN", (6, 8291): "WinBox", (17, 5060): "SIP", (6, 5060): "SIP", (6, 1883): "MQTT",
            (6, 8883): "MQTT", (17, 3478): "STUN", (6, 5223): "Apple Push", (6, 5228): "Google Push",
            (6, 23): "Telnet", (6, 8080): "HTTP", (6, 8443): "HTTPS", (6, 554): "RTSP", (17, 554): "RTSP",
            (6, 873): "rsync", (6, 502): "Modbus", (17, 161): "SNMP", (6, 3306): "MySQL", (6, 5432): "PostgreSQL",
            (6, 1433): "MS SQL", (6, 5900): "VNC", (6, 9100): "tisk", (6, 631): "tisk"}
PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}


def service_name(proto: int, port: int) -> str:
    if (proto, port) == (0, 0):
        return "ostatní"
    name = SERVICES.get((proto, port))
    p = PROTOS.get(proto, str(proto))
    return name or (f"{p}/{port}" if port else p)


# --- datagram parsing ------------------------------------------------------------------------------

class Parser:
    """NetFlow v5, v9 and IPFIX → list of flows. Templates are remembered per source (address, source id / observation domain)."""

    def __init__(self) -> None:
        self.templates: dict[tuple, list[tuple[int, int]] | None] = {}

    def parse(self, data: bytes, source: str) -> list[dict]:
        if len(data) < 4:
            return []
        ver = struct.unpack_from("!H", data)[0]
        try:
            if ver == 9:
                return self._v9(data, source)
            if ver == 10:
                return self._ipfix(data, source)
            if ver == 5:
                return self._v5(data)
        except (struct.error, IndexError, ValueError):
            pass
        return []

    @staticmethod
    def _v5(data: bytes) -> list[dict]:
        count = struct.unpack_from("!H", data, 2)[0]
        out = []
        for i in range(min(count, 30)):
            o = 24 + i * 48
            if o + 48 > len(data):
                break
            src, dst, _nh, _in, _out, pkts, octets, _f, _l, sport, dport, _pad, _fl, proto = struct.unpack_from(
                "!4s4s4sHHIIIIHHBBB", data, o)
            out.append({"src": str(ipaddress.ip_address(src)), "dst": str(ipaddress.ip_address(dst)),
                        "sport": sport, "dport": dport, "proto": proto, "bytes": octets, "pkts": pkts})
        return out

    def _remember(self, key: tuple, fields: list[tuple[int, int]] | None) -> None:
        if len(self.templates) >= MAX_TEMPLATES and key not in self.templates:
            self.templates.clear()   # protection against memory flooding; templates come again
        self.templates[key] = fields

    def _v9(self, data: bytes, source: str) -> list[dict]:
        sid = struct.unpack_from("!I", data, 16)[0]
        out: list[dict] = []
        o = 20
        while o + 4 <= len(data):
            fsid, flen = struct.unpack_from("!HH", data, o)
            if flen < 4 or o + flen > len(data):
                break
            body = data[o + 4:o + flen]
            if fsid == 0:
                p = 0
                while p + 4 <= len(body):
                    tid, n = struct.unpack_from("!HH", body, p)
                    p += 4
                    if p + 4 * n > len(body):
                        break
                    self._remember((source, sid, tid), [struct.unpack_from("!HH", body, p + 4 * i) for i in range(n)])
                    p += 4 * n
            elif fsid == 1:
                p = 0
                while p + 6 <= len(body):
                    tid, slen, olen = struct.unpack_from("!HHH", body, p)
                    self._remember((source, sid, tid), None)   # we do not read options data (exporter statistics)
                    p += 6 + slen + olen
                    if slen + olen == 0:
                        break
            elif fsid >= 256:
                out += self._records(body, self.templates.get((source, sid, fsid)))
            o += flen
        return out

    def _ipfix(self, data: bytes, source: str) -> list[dict]:
        total, _t, _seq, dom = struct.unpack_from("!HIII", data, 2)
        end = min(total, len(data))
        out: list[dict] = []
        o = 16
        while o + 4 <= end:
            sid, slen = struct.unpack_from("!HH", data, o)
            if slen < 4 or o + slen > end:
                break
            body = data[o + 4:o + slen]
            if sid in (2, 3):
                p = 0
                while p + 4 <= len(body):
                    tid, n = struct.unpack_from("!HH", body, p)
                    p += 4
                    if sid == 3:
                        p += 2   # number of scope fields
                    fields: list[tuple[int, int]] = []
                    ok = True
                    for _ in range(n):
                        if p + 4 > len(body):
                            ok = False
                            break
                        fid, fl = struct.unpack_from("!HH", body, p)
                        p += 4
                        if fid & 0x8000:
                            p += 4            # enterprise number; we do not read enterprise fields (id 0 = skip)
                            fid = 0
                        fields.append((fid, fl))
                    if not ok or n == 0:
                        break
                    self._remember((source, dom, tid), None if sid == 3 else fields)
            elif sid >= 256:
                out += self._records(body, self.templates.get((source, dom, sid)))
            o += slen
        return out

    @staticmethod
    def _records(body: bytes, fields: list[tuple[int, int]] | None) -> list[dict]:
        if not fields:
            return []
        fixed = sum(fl for _f, fl in fields if fl != 0xFFFF)
        out: list[dict] = []
        p = 0
        # a remainder shorter than the smallest record is padding
        while p + max(fixed, 1) <= len(body) and len(out) < 2000:
            rec: dict[str, Any] = {}
            for fid, fl in fields:
                if fl == 0xFFFF:              # variable length (IPFIX)
                    fl = body[p]
                    p += 1
                    if fl == 255:
                        fl = struct.unpack_from("!H", body, p)[0]
                        p += 2
                if p + fl > len(body):
                    return out
                name = _WANT.get(fid)
                if name:
                    raw = body[p:p + fl]
                    if fid in _ADDR:
                        if fl in (4, 16):
                            rec[name] = str(ipaddress.ip_address(raw))
                    elif fl <= 8:
                        rec[name] = int.from_bytes(raw, "big")
                p += fl
            if "src" in rec and "dst" in rec:
                out.append(rec)
            if fixed == 0:
                break
        return out


def _local(ip: str | None) -> bool:
    """An address from an internal (non-public) network? The zero address (an unfilled field) does not count."""
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not a.is_global and not a.is_unspecified and not a.is_multicast


def _reply(sport: int, dport: int) -> bool:
    """A flow between two internal addresses is a service reply (not a new attempt) when it goes from a lower service port to
    a higher client port. Two high ports (calls, P2P) cannot be told apart – they are taken as outgoing."""
    return 0 < sport < dport and sport < EPHEMERAL and (sport < 1024 or dport >= EPHEMERAL)


def classify(rec: dict) -> tuple[str, str, int, int, int, int] | None:
    """Flow → (client, peer, protocol, service port, bytes out, bytes in).

    Client = the side in the internal network. An outgoing flow has a local source; for an incoming one the destination
    is the gateway's public address and the local client is in the post-translation (NAT) address field. When no side is
    local, the source is taken as the client.
    Between two internal addresses the client is the one asking: the server's reply is added to its flow as downloaded
    data, not to the server as an attempt at a new port."""
    src, dst = rec.get("src"), rec.get("dst")
    if not src or not dst:
        return None
    proto = int(rec.get("proto") or 0) & 0xFF
    nbytes = int(rec.get("bytes") or 0)
    ports = proto in (6, 17, 132)
    sport = int(rec.get("sport") or 0) & 0xFFFF if ports else 0
    dport = int(rec.get("dport") or 0) & 0xFFFF if ports else 0
    nat_dst = rec.get("nat_dst")
    if _local(src):
        if _local(dst) and _reply(sport, dport):
            return dst, src, proto, sport, 0, nbytes
        return src, dst, proto, dport, nbytes, 0
    if _local(nat_dst) and nat_dst != dst:
        return str(nat_dst), src, proto, sport, 0, nbytes
    if _local(dst):
        return dst, src, proto, sport, 0, nbytes
    return src, dst, proto, dport, nbytes, 0


# --- enabling on the device ---------------------------------------------------------------------------

def config_body(enabled: bool, controller_ip: str, port: int, src_ip: str | None) -> str:
    """Script for the gateway: our flow target (recognized by address and port) and enabling traffic-flow.
    Foreign targets are left alone; when disabling, traffic-flow is turned off only when no other target remains."""
    ipaddress.ip_address(controller_ip)
    find = f"[find dst-address={controller_ip} port={int(port)}]"
    lines = [f"/ip traffic-flow target remove {find}"]
    if enabled:
        src = ""
        if src_ip:
            ipaddress.ip_address(src_ip)
            src = f" src-address={src_ip}"
        lines.append(f"/ip traffic-flow target add dst-address={controller_ip} port={int(port)} version=9{src}")
        # report an active flow after a minute (the default is 30 minutes – the chart would lag)
        lines.append("/ip traffic-flow set enabled=yes active-flow-timeout=1m")
        lines.append(f":log info {q('mtc: netflow zapnut')}")
    else:
        lines.append(":if ([:len [/ip traffic-flow target find]] = 0) do={ /ip traffic-flow set enabled=no }")
        lines.append(f":log info {q('mtc: netflow vypnut')}")
    return "\n".join(lines) + "\n"


def render(settings: Settings, cmd: dict, dev: dict) -> str:
    """Target = the concentrator's tunnel address (dst-nat to the controller, the source stays the gateway's tunnel IP)."""
    from .ipam import concentrator_address

    dst = settings.tunnel.controller_ip if settings.tunnel.local else str(concentrator_address(settings.tunnel.pool))
    return config_body(bool(cmd["params"].get("enabled")), dst, settings.flow.port, dev.get("tunnel_ip"))


def set_enabled(db: Database, tenant_id: Any, device_id: Any, enabled: bool, user_id: Any = None,
                ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        d = tx.fetchone("SELECT state, role, flow_enabled FROM device WHERE id = %(d)s", {"d": str(device_id)})
        if not d:
            raise NotFound("zařízení neexistuje")
        if d["state"] not in ("adopted", "offline"):
            raise ServiceError("sběr provozu lze zapnout jen spravovanému zařízení")
        if enabled and d["role"] != "gateway":
            raise ServiceError("sběr provozu se zapíná na bráně lokality (zařízení s rolí Brána)")
        tx.execute("""UPDATE device_command SET status = 'cancelled', finished_at = now() WHERE device_id = %(d)s
                      AND kind = 'flow' AND status = 'queued'""", {"d": str(device_id)})
        tx.execute("UPDATE device SET flow_enabled = %(e)s WHERE id = %(d)s", {"e": bool(enabled), "d": str(device_id)})
        cid = enqueue(tx, tenant_id, device_id, "flow", {"enabled": bool(enabled)}, user_id)
        audit(tx, "device.flow", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              before={"enabled": d["flow_enabled"]}, after={"enabled": bool(enabled), "command_id": cid}, ip=ip)
    return {"enabled": bool(enabled), "command_id": cid}


# --- receiving ----------------------------------------------------------------------------------------

class Collector:
    """Datagrams → flows → sums in memory → write per tenant. The source is verified against the gateways' tunnel IPs."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db, self.settings = db, settings
        self.parser = Parser()
        self.devices: dict[str, dict] = {}
        self.loaded = 0.0
        self.agg: dict[tuple, list[int]] = {}       # (device, hour, client, peer, proto, port) → [out, in, packets, flows]
        self.agg5: dict[tuple, list[int]] = {}      # (device, five-minute slot, client) → [out, in, flows]
        self.rate: dict[str, list] = defaultdict(lambda: [0, 0])
        self.dropped = 0
        self.last_flush = time.monotonic()

    def refresh(self, force: bool = False) -> None:
        if not force and time.monotonic() - self.loaded < 60:
            return
        with operator_scope(self.db) as tx:
            rows = tx.fetchall("""SELECT d.id, d.tenant_id, d.site_id, host(d.tunnel_ip) AS ip, s.flow_watch, s.flow_conf
                                  FROM device d JOIN site s ON s.id = d.site_id
                                  WHERE d.tunnel_ip IS NOT NULL AND d.flow_enabled AND d.state <> 'removed'""")
        from . import flowwatch

        self.devices = {r["ip"]: {"id": str(r["id"]), "tenant": str(r["tenant_id"]), "site": str(r["site_id"]),
                                  "watch": flowwatch.settings(r["flow_watch"]),
                                  "nets": [(ipaddress.ip_network(n["cidr"]), n["mode"]) for n in conf(r["flow_conf"])["nets"]]}
                        for r in rows}
        self.loaded = time.monotonic()

    def receive(self, data: bytes, addr: str, now: float | None = None) -> int:
        """Returns the number of counted flows (0 = unknown source, limit or nothing to read)."""
        now = now or time.time()
        d = self.devices.get(addr)
        if not d:
            return 0
        minute = int(now // 60)
        r = self.rate[d["id"]]
        if r[0] != minute:
            r[0], r[1] = minute, 0
        r[1] += 1
        if r[1] > self.settings.flow.max_packets_per_minute:
            self.dropped += 1
            return 0
        hour = datetime.fromtimestamp(now - now % 3600, timezone.utc)
        five = datetime.fromtimestamp(now - now % 300, timezone.utc)
        n = 0
        for rec in self.parser.parse(data, addr):
            c = classify(rec)
            if not c:
                continue
            client, peer, proto, port, up, down = c
            mode = net_mode(d.get("nets") or [], client)
            if mode == "off":
                continue                                 # a network that is not monitored at all (e.g. guest Wi-Fi)
            if mode == "no_peers":
                peer = "0.0.0.0"                         # only volume and service, not where
            key = (d["id"], hour, client, peer, proto, port)
            a = self.agg.get(key)
            if a is None:
                if len(self.agg) >= MAX_KEYS:
                    # above the cap not even per client (the sender can make up client addresses)
                    key = (d["id"], hour, "0.0.0.0", *OTHER)
                a = self.agg.setdefault(key, [0, 0, 0, 0])
            a[0] += up
            a[1] += down
            a[2] += int(rec.get("pkts") or 0)
            a[3] += 1
            k5 = (d["id"], five, client)
            b = self.agg5.get(k5)
            if b is None:
                if len(self.agg5) >= MAX_KEYS:
                    k5 = (d["id"], five, "0.0.0.0")
                b = self.agg5.setdefault(k5, [0, 0, 0])
            b[0] += up
            b[1] += down
            b[2] += 1
            n += 1
        return n

    def _flush5(self, agg5: dict[tuple, list[int]], dev: dict[str, dict]) -> None:
        by_tenant: dict[str, list] = defaultdict(list)
        for (did, at, client), val in _five_rows(agg5).items():
            if did in dev:
                by_tenant[dev[did]["tenant"]].append((did, at, client, val))
        for tenant, items in by_tenant.items():
            with tenant_scope(self.db, tenant) as tx:
                for did, at, client, (up, down, flows) in items:
                    tx.execute(
                        """INSERT INTO flow_5min (tenant_id, site_id, device_id, at, client, bytes_up, bytes_down, flows)
                           VALUES (%(t)s, %(s)s, %(d)s, %(a)s, %(c)s::inet, %(u)s, %(dn)s, %(f)s)
                           ON CONFLICT (device_id, at, client) DO UPDATE SET
                               bytes_up = flow_5min.bytes_up + EXCLUDED.bytes_up,
                               bytes_down = flow_5min.bytes_down + EXCLUDED.bytes_down,
                               flows = flow_5min.flows + EXCLUDED.flows""",
                        {"t": tenant, "s": dev[did]["site"], "d": did, "a": at, "c": client, "u": up, "dn": down, "f": flows})

    def _watch(self, agg: dict[tuple, list[int]], dev: dict[str, dict]) -> None:
        """Scanning and password guessing from the untrimmed batch (flowwatch.detect) – an error here must not stop writing the sums."""
        from . import flowwatch

        try:
            by_tenant: dict[str, list] = defaultdict(list)
            for f in flowwatch.detect(agg, {did: d.get("watch") for did, d in dev.items()}):
                if f["device"] in dev:
                    by_tenant[dev[f["device"]]["tenant"]].append(f)
            for tenant, items in by_tenant.items():
                with tenant_scope(self.db, tenant) as tx:
                    for f in items:
                        flowwatch.store(tx, tenant, dev[f["device"]]["site"], [f])
        except Exception:
            log.exception("zjištění z provozu se nepodařilo zapsat")

    def due(self) -> bool:
        return time.monotonic() - self.last_flush >= FLUSH_SECONDS

    def flush(self) -> int:
        """Writes the sums. Per gateway and hour at most max_rows_per_hour largest rows from this batch go into the DB,
        the rest is summed per client into "other"."""
        agg, self.agg = self.agg, {}
        agg5, self.agg5 = self.agg5, {}
        self.last_flush = time.monotonic()
        if not agg:
            return 0
        dev = {d["id"]: d for d in self.devices.values()}
        self._flush5(agg5, dev)
        self._watch(agg, dev)
        groups: dict[tuple, list] = defaultdict(list)
        for key, val in agg.items():
            groups[key[:2]].append((key, val))
        limit = self.settings.flow.max_rows_per_hour
        rows: dict[str, dict[tuple, list[int]]] = defaultdict(dict)
        for (did, _hour), items in groups.items():
            d = dev.get(did)
            if not d:
                continue   # collection turned off in the meantime
            items.sort(key=lambda kv: kv[1][0] + kv[1][1], reverse=True)
            out = rows[d["tenant"]]
            for i, (key, val) in enumerate(items):
                if i >= limit and key[3:] != OTHER:
                    key = (*key[:3], *OTHER)
                cur = out.get(key)
                if cur is None:
                    out[key] = list(val)
                else:
                    for j in range(4):
                        cur[j] += val[j]
        n = 0
        for tenant, items2 in rows.items():
            with tenant_scope(self.db, tenant) as tx:
                for (did, hour, client, peer, proto, port), (up, down, pkts, flows) in items2.items():
                    tx.execute(
                        """INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port,
                                                    bytes_up, bytes_down, packets, flows)
                           VALUES (%(t)s, %(s)s, %(d)s, %(h)s, %(c)s::inet, %(p)s::inet, %(pr)s, %(po)s,
                                   %(u)s, %(dn)s, %(k)s, %(f)s)
                           ON CONFLICT (device_id, hour, client, peer, proto, port) DO UPDATE SET
                               bytes_up = flow_hourly.bytes_up + EXCLUDED.bytes_up,
                               bytes_down = flow_hourly.bytes_down + EXCLUDED.bytes_down,
                               packets = flow_hourly.packets + EXCLUDED.packets,
                               flows = flow_hourly.flows + EXCLUDED.flows""",
                        {"t": tenant, "s": dev[did]["site"], "d": did, "h": hour, "c": client, "p": peer, "pr": proto,
                         "po": port, "u": up, "dn": down, "k": pkts, "f": flows})
                    n += 1
        return n


def _five_rows(agg5: dict[tuple, list[int]], limit: int = FIVE_MAX_CLIENTS) -> dict[tuple, list[int]]:
    """Per gateway and five-minute slot at most `limit` largest clients, the rest into the 0.0.0.0 row."""
    groups: dict[tuple, list] = defaultdict(list)
    for key, val in agg5.items():
        groups[key[:2]].append((key, val))
    out: dict[tuple, list[int]] = {}
    for items in groups.values():
        items.sort(key=lambda kv: kv[1][0] + kv[1][1], reverse=True)
        for i, (key, val) in enumerate(items):
            if i >= limit:
                key = (*key[:2], "0.0.0.0")
            cur = out.get(key)
            if cur is None:
                out[key] = list(val)
            else:
                for j in range(3):
                    cur[j] += val[j]
    return out


def compact(db: Database, keep: int) -> int:
    """Closed hours (the last three): above the `keep` largest rows per gateway and hour the rest is summed into "other"."""
    with operator_scope(db) as tx:
        r = tx.fetchone(
            """WITH r AS (
                   SELECT ctid AS c, row_number() OVER (PARTITION BY device_id, hour
                                                        ORDER BY bytes_up + bytes_down DESC) AS rn
                   FROM flow_hourly
                   WHERE hour < date_trunc('hour', now()) AND hour >= date_trunc('hour', now()) - interval '3 hours'
                     AND NOT (peer = '0.0.0.0'::inet AND proto = 0 AND port = 0)),
               del AS (DELETE FROM flow_hourly f USING r WHERE f.ctid = r.c AND r.rn > %(k)s::int
                       RETURNING f.tenant_id, f.site_id, f.device_id, f.hour, f.client, f.bytes_up, f.bytes_down,
                                 f.packets, f.flows),
               ins AS (INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port,
                                                bytes_up, bytes_down, packets, flows)
                       SELECT tenant_id, site_id, device_id, hour, client, '0.0.0.0'::inet, 0, 0, sum(bytes_up),
                              sum(bytes_down), sum(packets), sum(flows)::int FROM del
                       GROUP BY tenant_id, site_id, device_id, hour, client
                       ON CONFLICT (device_id, hour, client, peer, proto, port) DO UPDATE SET
                           bytes_up = flow_hourly.bytes_up + EXCLUDED.bytes_up,
                           bytes_down = flow_hourly.bytes_down + EXCLUDED.bytes_down,
                           packets = flow_hourly.packets + EXCLUDED.packets,
                           flows = flow_hourly.flows + EXCLUDED.flows
                       RETURNING 1)
               SELECT (SELECT count(*) FROM del) AS n, (SELECT count(*) FROM ins) AS m""", {"k": int(keep)})
    return int(r["n"])


def retention(db: Database, days: int) -> int:
    """Cleanup by the site settings (site.flow_conf); without them `days` days of hourly and 48 hours of five-minute sums."""
    with operator_scope(db) as tx:
        r = tx.fetchone(
            """WITH d AS (DELETE FROM flow_hourly f USING site s WHERE s.id = f.site_id
                            AND f.hour < now() - make_interval(days => coalesce((s.flow_conf->>'keep_days')::int, %(n)s::int))
                          RETURNING 1) SELECT count(*) AS n FROM d""", {"n": int(days)})
        tx.execute("""DELETE FROM flow_5min f USING site s WHERE s.id = f.site_id
                        AND f.at < now() - make_interval(hours => coalesce((s.flow_conf->>'keep_5min_hours')::int, %(h)s::int))""",
                   {"h": FIVE_KEEP_HOURS})
        tx.execute("DELETE FROM flow_finding WHERE last_at < now() - interval '30 days'")
    return int(r["n"])


# --- site collection settings (site.flow_conf) -----------------------------------------------------------------

NET_MODES = ("no_peers", "off")     # a network with a special mode: do not store destinations | do not monitor at all
CONF_LIMITS = {"keep_5min_hours": (6, 168), "keep_days": (1, 400)}
MAX_NETS = 20


def conf(raw: Any, default_days: int = 30) -> dict:
    """Stored collection settings completed with defaults: {keep_5min_hours, keep_days, audit_views, nets}."""
    raw = raw if isinstance(raw, dict) else {}
    out: dict[str, Any] = {"keep_5min_hours": FIVE_KEEP_HOURS, "keep_days": int(default_days), "audit_views": True, "nets": []}
    for k, (lo, hi) in CONF_LIMITS.items():
        v = raw.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
            out[k] = v
    if isinstance(raw.get("audit_views"), bool):
        out["audit_views"] = raw["audit_views"]
    for n in raw.get("nets") if isinstance(raw.get("nets"), list) else []:
        try:
            net = ipaddress.ip_network(str(n.get("cidr")), strict=False)
        except (ValueError, AttributeError):
            continue
        if n.get("mode") in NET_MODES:
            out["nets"].append({"cidr": str(net), "mode": n["mode"]})
    return out


def clean_conf(data: Any) -> dict:
    """Validates the collection settings from the form."""
    if not isinstance(data, dict):
        raise ServiceError("čekám objekt s nastavením")
    out: dict[str, Any] = {}
    for k, v in data.items():
        if k in CONF_LIMITS:
            lo, hi = CONF_LIMITS[k]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ServiceError(f"{k}: celé číslo {lo}–{hi}")
            out[k] = v
        elif k == "audit_views":
            if not isinstance(v, bool):
                raise ServiceError("audit_views: ano nebo ne")
            out[k] = v
        elif k == "nets":
            if not isinstance(v, list) or len(v) > MAX_NETS:
                raise ServiceError(f"sítí se zvláštním režimem může být nejvýš {MAX_NETS}")
            nets, seen = [], set()
            for n in v:
                try:
                    net = ipaddress.ip_network(str((n or {}).get("cidr") or "").strip(), strict=False)
                except (ValueError, AttributeError):
                    raise ServiceError("síť zapiš jako adresu s maskou, např. 192.168.40.0/24") from None
                if (n or {}).get("mode") not in NET_MODES:
                    raise ServiceError("režim sítě je „neukládat cíle“ nebo „nesledovat“")
                if str(net) in seen:
                    raise ServiceError(f"síť {net} je v seznamu dvakrát")
                seen.add(str(net))
                nets.append({"cidr": str(net), "mode": n["mode"]})
            out[k] = nets
        else:
            raise ServiceError(f"neznámé nastavení {k}")
    return out


def net_mode(nets: list[tuple[Any, str]], client: str) -> str | None:
    """Mode of the network the client belongs to (None = normal monitoring). On overlap the stricter one wins ("do not monitor")."""
    if not nets:
        return None
    try:
        ip = ipaddress.ip_address(client)
    except ValueError:
        return None
    found = None
    for net, mode in nets:
        if ip.version == net.version and ip in net:
            if mode == "off":
                return "off"
            found = mode
    return found


# --- destination names from the gateway DNS cache -----------------------------------------------------------------------------

DNS_EVERY_MIN = 5           # cache entries live briefly (TTL), so it is read often
DNS_MAX_ROWS = 20000        # cap of processed entries per read
DNS_KEEP_DAYS = 30
DNS_DUE = f"flow_enabled AND (dns_at IS NULL OR dns_at < now() - interval '{DNS_EVERY_MIN} minutes')"


def names_from_cache(rows: Any) -> dict[str, str]:
    """`/ip/dns/cache/all` → {address: the name the client asked for}.

    An A/AAAA record often carries only the canonical name from the end of the CNAME chain (e1234.akamaiedge.net); so the
    name the chain started with (www.firma.cz) is traced back. Names ending with a dot are cleaned, addresses are validated."""
    alias: dict[str, str] = {}
    addr: list[tuple[str, str]] = []
    for r in (rows if isinstance(rows, list) else [])[:DNS_MAX_ROWS]:
        if not isinstance(r, dict):
            continue
        name = str(r.get("name") or "").strip().rstrip(".").lower()
        data = str(r.get("data") or r.get("address") or "").strip().rstrip(".")
        kind = str(r.get("type") or "A").upper()
        if not name or not data or len(name) > 253:
            continue
        if kind == "CNAME":
            alias.setdefault(data.lower(), name)
        elif kind in ("A", "AAAA"):
            addr.append((data, name))
    out: dict[str, str] = {}
    for ip, name in addr:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        for _ in range(8):                               # against a looping chain
            if name not in alias:
                break
            name = alias[name]
        out.setdefault(ip, name)
    return out


def store_names(db: Database, tenant_id: Any, site_id: Any, device_id: Any, names: dict[str, str]) -> int:
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("UPDATE device SET dns_at = now() WHERE id = %(d)s", {"d": str(device_id)})
        if not names or not site_id:
            return 0
        tx.execute(
            """INSERT INTO dns_seen (tenant_id, site_id, ip, name)
               SELECT %(t)s::uuid, %(s)s::uuid, x.ip::inet, x.name
               FROM jsonb_to_recordset(%(rows)s::jsonb) AS x(ip text, name text)
               ON CONFLICT (site_id, ip) DO UPDATE SET name = EXCLUDED.name, seen_at = now()""",
            {"t": str(tenant_id), "s": str(site_id), "rows": [{"ip": k, "name": v} for k, v in names.items()]})
        tx.execute("DELETE FROM dns_seen WHERE site_id = %(s)s AND seen_at < now() - make_interval(days => %(k)s::int)",
                   {"s": str(site_id), "k": DNS_KEEP_DAYS})
        return len(names)


def registrable(name: str) -> str:
    """Shortened name for the overview: the last two parts (three for two-part suffixes like co.uk)."""
    parts = name.split(".")
    if len(parts) <= 2:
        return name
    n = 3 if len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") else 2
    return ".".join(parts[-n:])


# --- reading for the UI ----------------------------------------------------------------------------------

def _when(v: Any) -> datetime | None:
    if not v:
        return None
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        raise ServiceError("neplatný čas úseku") from None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def site_traffic(tx: Tx, site_id: Any, hours: int = 24, client: str | None = None, top: int = 15,
                 start: Any = None, end: Any = None, group: Any = None, names: bool = False,
                 devices: list[str] | None = None) -> dict:
    """Site traffic over the last `hours` hours: gateways and collection state, sums, time series, the most active clients,
    peers and services. With `client` (IP) only for one client, with `group` (group id) only for its clients.

    The series is per 5 minutes while the window reaches only into the time five-minute sums are kept
    (`FIVE_KEEP_HOURS`), otherwise hourly. `start`/`end` select a range: clients are then counted exactly from the
    five-minute sums, peers and services from the hours the range touches (they are not stored more finely).

    `names`: add names from the gateway DNS cache (`dns_seen`) to peers – only for roles allowed to see them.
    With `client` additionally `conversations` (with whom and by which service it talked, new destinations) and
    `baseline` (a usual day)."""
    if client:
        try:
            client = str(ipaddress.ip_address(client))
        except ValueError:
            raise ServiceError("neplatná adresa klienta")
    start, end = _when(start), _when(end)
    if start and end and end <= start:
        raise ServiceError("úsek končí dřív, než začíná")
    gws = tx.fetchall(
        """SELECT d.id, coalesce(nullif(d.identity, ''), d.serial) AS name, d.state, d.flow_enabled,
                  (d.tunnel_ip IS NOT NULL) AS tunnel,
                  (SELECT max(hour) FROM flow_hourly f WHERE f.device_id = d.id) AS last_hour,
                  (SELECT coalesce(sum(flows), 0) FROM flow_5min m WHERE m.device_id = d.id
                     AND m.at >= date_bin('5 minutes', now(), 'epoch') - interval '10 minutes'
                     AND m.at < date_bin('5 minutes', now(), 'epoch') - interval '5 minutes') AS flows_5m
           FROM device d WHERE d.site_id = %(s)s AND d.state IN ('adopted', 'offline')
             AND (d.role = 'gateway' OR d.flow_enabled) ORDER BY name""", {"s": str(site_id)})
    ips = None
    if group:
        # group clients → their addresses in the site (a group bound to another site has none here)
        ips = [r["ip"] for r in tx.fetchall(
            """SELECT DISTINCT c.ip FROM grp g JOIN grp_member m ON m.grp_id = g.id AND m.kind = 'client'
                    JOIN client c ON c.mac = m.ref AND c.site_id = %(s)s AND c.ip IS NOT NULL
               WHERE g.id = %(g)s AND (g.site_id IS NULL OR g.site_id = %(s)s)""", {"s": str(site_id), "g": str(group)})]
    if devices and not tx.fetchone(
            """SELECT 1 FROM device WHERE site_id = %(s)s AND role = 'gateway'
                 AND id = ANY(string_to_array(%(ds)s, ',')::uuid[])""", {"s": str(site_id), "ds": ",".join(devices)}):
        # clients connected to the selected devices (the Traffic section with a device selection); with the gateway in the selection
        # everything goes through it, so it is not filtered
        dev_ips = {r["ip"] for r in tx.fetchall(
            """SELECT DISTINCT ip FROM client WHERE site_id = %(s)s AND ip IS NOT NULL
                 AND device_id = ANY(string_to_array(%(ds)s, ',')::uuid[])""", {"s": str(site_id), "ds": ",".join(devices)})}
        ips = sorted(dev_ips if ips is None else dev_ips & set(ips))
    p = {"s": str(site_id), "h": int(hours), "c": client, "n": int(top), "a": start, "b": end,
         "ips": ",".join(ips) if ips is not None else None}
    scope = """f.site_id = %(s)s AND (%(c)s::text IS NULL OR f.client = %(c)s::inet)
               AND (%(ips)s::text IS NULL OR host(f.client) = ANY(string_to_array(%(ips)s::text, ',')))"""
    # hourly sums: the window, or the hours the selected range touches
    where = scope + """ AND f.hour > now() - make_interval(hours => %(h)s::int)
               AND (%(a)s::timestamptz IS NULL OR f.hour >= date_trunc('hour', %(a)s::timestamptz))
               AND (%(b)s::timestamptz IS NULL OR f.hour < %(b)s::timestamptz)"""
    five = scope + """ AND f.at > now() - make_interval(hours => %(h)s::int)
               AND (%(a)s::timestamptz IS NULL OR f.at >= %(a)s::timestamptz)
               AND (%(b)s::timestamptz IS NULL OR f.at < %(b)s::timestamptz)"""
    site_conf = conf((tx.fetchone("SELECT flow_conf FROM site WHERE id = %(s)s", {"s": str(site_id)}) or {}).get("flow_conf"))
    fine = int(hours) <= site_conf["keep_5min_hours"] and bool(tx.fetchone(f"SELECT 1 FROM flow_5min f WHERE {five} LIMIT 1", p))
    exact = fine and bool(start or end)                  # range: clients and the sum exactly from the five-minute sums
    if exact:
        tot = tx.fetchone(f"""SELECT coalesce(sum(bytes_up), 0) AS up, coalesce(sum(bytes_down), 0) AS down,
                                     coalesce(sum(flows), 0) AS flows, count(DISTINCT client) AS clients
                              FROM flow_5min f WHERE {five}""", p)
    else:
        tot = tx.fetchone(f"""SELECT coalesce(sum(bytes_up), 0) AS up, coalesce(sum(bytes_down), 0) AS down,
                                     coalesce(sum(flows), 0) AS flows, count(DISTINCT client) AS clients
                              FROM flow_hourly f WHERE {where}""", p)
    if fine:
        # the series always for the whole window (the range is only highlighted in the chart), not just for the selected range
        series = tx.fetchall(f"""SELECT f.at AS hour, sum(bytes_up) AS up, sum(bytes_down) AS down FROM flow_5min f
                                 WHERE {scope} AND f.at > now() - make_interval(hours => %(h)s::int)
                                 GROUP BY f.at ORDER BY f.at""", p)
    else:
        series = tx.fetchall(f"""SELECT f.hour, sum(bytes_up) AS up, sum(bytes_down) AS down FROM flow_hourly f
                                 WHERE {scope} AND f.hour > now() - make_interval(hours => %(h)s::int)
                                 GROUP BY f.hour ORDER BY f.hour""", p)
    ctab, cwhere = ("flow_5min", five) if exact else ("flow_hourly", where)
    clients = tx.fetchall(
        f"""SELECT host(f.client) AS ip, sum(f.bytes_up) AS up, sum(f.bytes_down) AS down, sum(f.flows) AS flows,
                   (SELECT c.mac FROM client c WHERE c.site_id = %(s)s AND c.ip = host(f.client)
                    ORDER BY c.last_seen DESC LIMIT 1) AS mac,
                   (SELECT c.hostname FROM client c WHERE c.site_id = %(s)s AND c.ip = host(f.client)
                    ORDER BY c.last_seen DESC LIMIT 1) AS hostname
            FROM {ctab} f WHERE {cwhere} AND f.client <> '0.0.0.0'::inet
            GROUP BY f.client ORDER BY sum(f.bytes_up) + sum(f.bytes_down) DESC LIMIT %(n)s""", p)
    peers = tx.fetchall(
        f"""SELECT host(peer) AS ip, sum(bytes_up) AS up, sum(bytes_down) AS down, count(DISTINCT client) AS clients,
                   (array_agg(port ORDER BY bytes_up + bytes_down DESC))[1] AS port,
                   (array_agg(proto ORDER BY bytes_up + bytes_down DESC))[1] AS proto
            FROM flow_hourly f WHERE {where} AND peer <> '0.0.0.0'::inet
            GROUP BY peer ORDER BY sum(bytes_up) + sum(bytes_down) DESC LIMIT %(n)s""", p)
    services = tx.fetchall(
        f"""SELECT proto, port, sum(bytes_up) AS up, sum(bytes_down) AS down, count(DISTINCT client) AS clients
            FROM flow_hourly f WHERE {where}
            GROUP BY proto, port ORDER BY sum(bytes_up) + sum(bytes_down) DESC LIMIT %(n)s""", p)

    def num(r: dict, *keys: str) -> dict:
        return {**r, **{k: int(r[k] or 0) for k in keys}}

    conv: list[dict] = []
    baseline = None
    if client:
        conv = tx.fetchall(
            f"""SELECT host(peer) AS ip, proto, port, sum(bytes_up) AS up, sum(bytes_down) AS down, sum(flows) AS flows,
                       min(hour) AS first, max(hour) AS last,
                       NOT EXISTS (SELECT 1 FROM flow_hourly o WHERE o.site_id = f.site_id AND o.client = f.client
                                   AND o.peer = f.peer AND o.hour <= now() - make_interval(hours => %(h)s::int)
                                   AND o.hour > now() - make_interval(hours => %(h)s::int) - interval '7 days') AS fresh
                FROM flow_hourly f WHERE {where} AND peer <> '0.0.0.0'::inet
                GROUP BY f.site_id, f.client, peer, proto, port
                ORDER BY sum(bytes_up) + sum(bytes_down) DESC LIMIT 50""", p)
        # usual day: the average over days the client transferred anything at all in the previous week
        b = tx.fetchone(
            """SELECT coalesce(sum(bytes_up), 0) AS up, coalesce(sum(bytes_down), 0) AS down,
                      count(DISTINCT date_trunc('day', hour)) AS days
               FROM flow_hourly f WHERE f.site_id = %(s)s AND f.client = %(c)s::inet
                 AND f.hour <= now() - interval '24 hours' AND f.hour > now() - interval '8 days'""", p)
        today = tx.fetchone(
            """SELECT coalesce(sum(bytes_up), 0) AS up, coalesce(sum(bytes_down), 0) AS down
               FROM flow_hourly f WHERE f.site_id = %(s)s AND f.client = %(c)s::inet AND f.hour > now() - interval '24 hours'""", p)
        days = int(b["days"] or 0)
        baseline = {"days": days, "day_up": int(b["up"]) // days if days else None, "day_down": int(b["down"]) // days if days else None,
                    "last24_up": int(today["up"]), "last24_down": int(today["down"]),
                    "new_peers": sum(1 for r in conv if r["fresh"]) if days else None}
    found: dict[str, str] = {}
    if names:
        ips = sorted({r["ip"] for r in peers} | {r["ip"] for r in conv})
        if ips:
            found = {r["ip"]: r["name"] for r in tx.fetchall(
                "SELECT host(ip) AS ip, name FROM dns_seen WHERE site_id = %(s)s AND host(ip) = ANY(string_to_array(%(l)s::text, ','))",
                {"s": str(site_id), "l": ",".join(ips)})}
    local = {r["ip"]: (r["hostname"] or r["mac"]) for r in tx.fetchall(
        """SELECT DISTINCT ON (c.ip) c.ip, c.hostname, c.mac FROM client c
           WHERE c.site_id = %(s)s AND c.ip IS NOT NULL ORDER BY c.ip, c.last_seen DESC""", {"s": str(site_id)})} if (peers or conv) else {}

    from . import flowwatch, geoip

    geo = geoip.lookup(tx, {r["ip"] for r in peers} | {r["ip"] for r in conv}) if (peers or conv) else {}

    def who(ip: str) -> dict:
        """Peer description: name from DNS, a client of the same site (traffic between networks), country and network."""
        n, g = found.get(ip), geo.get(ip) or {}
        return {"name": n, "domain": registrable(n) if n else None, "local": local.get(ip), "cc": g.get("cc"), "asn": g.get("asn")}

    return {
        "hours": int(hours), "client": client, "group": str(group) if group else None,
        "start": start, "end": end, "step": 300 if fine else 3600, "five_keep_hours": site_conf["keep_5min_hours"],
        "audit_views": site_conf["audit_views"], "hidden_nets": len(site_conf["nets"]),
        "gateways": [{"id": str(g["id"]), "name": g["name"], "state": g["state"], "enabled": g["flow_enabled"],
                      "tunnel": bool(g["tunnel"]), "last_hour": g["last_hour"],
                      "flows_per_s": round(int(g["flows_5m"] or 0) / 300, 1)} for g in gws],
        "total": num(tot, "up", "down", "flows", "clients"),
        "series": [num(r, "up", "down") for r in series],
        "clients": [num(r, "up", "down", "flows") for r in clients],
        "peers": [dict(num(r, "up", "down", "clients"), service=service_name(int(r["proto"]), int(r["port"])), **who(r["ip"]))
                  for r in peers],
        "names": bool(names), "geo": geoip.status(tx)["attribution"],
        "findings": flowwatch.site_findings(tx, site_id),
        "conversations": [dict(num(r, "up", "down", "flows"), service=service_name(int(r["proto"]), int(r["port"])),
                               fresh=bool(r["fresh"]) and bool(baseline and baseline["days"]), **who(r["ip"])) for r in conv],
        "baseline": baseline,
        "services": [dict(num(r, "up", "down", "clients"), name=service_name(int(r["proto"]), int(r["port"])))
                     for r in services],
    }
