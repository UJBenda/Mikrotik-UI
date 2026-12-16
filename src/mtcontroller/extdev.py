"""Foreign devices: devices of other vendors the controller only polls for state.

Two kinds:
- `airos` – Ubiquiti airOS 8 via its web interface (login at /api/auth, state from /status.cgi). One query shows both
  ends of the wireless link, so adding one of them is enough; the peer shows up in the list by itself ("via …").
- `snmp` – anything that speaks SNMP v1 or v2c (a switch with SwOS, a UPS, a radio). What is read is said by the
  template (snmptpl.py): ports from IF-MIB and a list of values with a unit and limits. The community is stored the
  same way as a password.

Principles:
- read-only: the controller configures, restarts or updates nothing on a foreign device,
- the device certificate is its own (unsigned), so its fingerprint is pinned when adding; the credentials are sent
  only over a connection whose certificate has exactly this fingerprint (the same procedure as with RouterOS REST),
- the password is in the DB only wrapped by SecretBox with a context bound to the record and is never logged,
- the controller polls directly from its network (local mode or the customer's routed network); the address must be an IP.

Alerts are stored as ordinary alerts on the MikroTik on whose port the foreign device hangs (by MAC address),
otherwise on the site gateway – the `alert` table is bound to a managed device.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
import uuid
from typing import Any
from urllib.parse import urlencode

from . import snmp, snmptpl
from .db import Database, Tx, operator_scope, tenant_scope
from .rosapi import PinMismatch, _PinnedConnection, normalize_fp
from .security import SealedSecret, SecretBox
from .services import NotFound, ServiceError, audit

log = logging.getLogger("mtcontroller.extdev")

KINDS = ("airos", "snmp")
PORTS = {"airos": 443, "snmp": 161}
MAX_IFS = 128
MAX_FDB = 1024          # at most this many MAC addresses from the foreign device's bridge table
POLL_EVERY_S = 60
SAMPLE_EVERY_MIN = 5
SAMPLE_DAYS = 45
TIMEOUT = 8.0
MAX_BODY = 2 * 1024 * 1024
FDB_KEEP_DAYS = 7           # how long the map remembers behind which port of the foreign device a managed device was
FAILS_DOWN = 3          # this many times in a row without an answer before an outage is reported
LINK_LOST_MIN = 2       # how long a link may be without a peer (restart, update)
SIGNAL_GAP_DB = 6       # signal worse than expected by this many dB
MEM_LOW_PCT = 15        # free memory below this many percent
_FP = re.compile(r"^[0-9a-f]{64}$")
_KEY = re.compile(r"^[0-9A-F]{12}-[0-9A-F]{12}$")


class ExtError(ServiceError):
    pass


class AuthFailed(ExtError):
    pass


class NoAnswer(ExtError):
    """The device did not answer the query at all (for SNMP: wrong community, version, or a filter)."""


# --- adresa a TLS ---------------------------------------------------------------------------------------------


def parse_address(v: Any, default: int = 443) -> tuple[str, int]:
    """'192.168.1.20', '192.168.1.20:8443' or '[fd00::1]:443' → (host, port). Only IP addresses of the customer network."""
    s = str(v or "").strip()
    host, port = s, default
    m = re.match(r"^\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?$", s) or re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$", s)
    if m:
        host, port = m.group(1), int(m.group(2) or default)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ServiceError("adresa musí být IP adresa zařízení (volitelně s portem, např. 192.168.1.20:8443)") from None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ServiceError("tahle adresa nepatří zařízení v síti")
    if not 1 <= port <= 65535:
        raise ServiceError("port musí být 1–65535")
    return str(ip), port


def site_networks(tx: Tx, site_id: Any) -> list:
    """Internal networks of the site: subnets from the intent (Settings → Networks) and connected networks the site devices
    report in the inventory. Only non-public ranges; /31 and /32 addresses (tunnels, PPP) do not count."""
    nets: set = set()
    r = tx.fetchone("SELECT data FROM site_policy WHERE site_id = %(s)s AND module = 'intent'", {"s": str(site_id)})
    for n in ((r or {}).get("data") or {}).get("networks") or []:
        try:
            nets.add(ipaddress.ip_network(str(n.get("subnet") or ""), strict=False))
        except ValueError:
            pass
    for row in tx.fetchall(
            """SELECT i.data FROM device_inventory i JOIN device d ON d.id = i.device_id
               WHERE d.site_id = %(s)s AND d.state IN ('adopted', 'offline') AND i.section = 'addresses'""",
            {"s": str(site_id)}):
        for a in row["data"] if isinstance(row["data"], list) else []:
            if not isinstance(a, dict) or str(a.get("disabled")).lower() in ("true", "yes"):
                continue
            try:
                net = ipaddress.ip_interface(str(a.get("address"))).network
            except ValueError:
                continue
            if net.prefixlen < net.max_prefixlen - 1:
                nets.add(net)
    return sorted((n for n in nets if not n.is_global and n.prefixlen > 0), key=lambda n: (n.version, n))


def check_site_address(host: str, nets: list, blocked: list | None = None) -> None:
    """The controller may poll only devices in the site's internal network – not anywhere the user points (network
    scanning, other customers through tunnels, the controller itself)."""
    ip = ipaddress.ip_address(host)
    for b in blocked or []:
        if ip in b:
            raise ServiceError(f"adresa {ip} patří do sítě tunelů nebo controlleru – sem se cizí zařízení přidat nedá")
    if ip.is_global:
        raise ServiceError(f"adresa {ip} je veřejná – cizí zařízení musí být ve vnitřní síti lokality")
    if not nets:
        raise ServiceError("lokalita zatím nemá známé sítě – doplň podsítě v Nastavení → Sítě, nebo počkej, až zařízení "
                           "lokality pošlou inventuru")
    if not any(ip in n for n in nets):
        shown = ", ".join(str(n) for n in nets[:6]) + (" …" if len(nets) > 6 else "")
        raise ServiceError(f"adresa {ip} neleží v žádné síti lokality ({shown})")


def blocked_networks(settings: Any) -> list:
    """Networks where a foreign device must not be added: the tunnel range and the controller address."""
    out = []
    t = getattr(settings, "tunnel", None)
    for v in (getattr(t, "pool", None), getattr(t, "controller_ip", None)):
        try:
            if v:
                out.append(ipaddress.ip_network(str(v), strict=False))
        except ValueError:
            pass
    return out


def _site_checked(db: Database, tenant_id: Any, site_id: Any, host: str, settings: Any) -> None:
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        nets = site_networks(tx, site_id)
    check_site_address(host, nets, blocked_networks(settings))


def format_address(host: str, port: int, default: int = 443) -> str:
    if port == default:
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def fetch_fingerprint(host: str, port: int, timeout: float = TIMEOUT) -> str:
    """SHA-256 fingerprint of the certificate the device offers. Only the TLS handshake – nothing is sent, least of all a password.
    The chain is not verified (the certificate is self-made); a human confirms the fingerprint and an exact match is
    required from then on."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw) as s:
                der = s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        raise ExtError(f"zařízení na {format_address(host, port)} neodpovídá přes HTTPS ({type(e).__name__})") from None
    if not der:
        raise ExtError("zařízení nenabídlo certifikát")
    return hashlib.sha256(der).hexdigest()


def pretty_fp(fp: str) -> str:
    fp = normalize_fp(fp).upper()
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))


# --- airOS 8 --------------------------------------------------------------------------------------------------

_sessions: dict[str, dict] = {}      # {key: {cookie, csrf}} – so the controller does not log in again every minute


def _read(conn: http.client.HTTPConnection, method: str, path: str, body: str | None = None,
          headers: dict | None = None) -> tuple[http.client.HTTPResponse, bytes]:
    conn.request(method, path, body=body, headers=headers or {})
    r = conn.getresponse()
    data = r.read(MAX_BODY + 1)
    if len(data) > MAX_BODY:
        raise ExtError("odpověď zařízení je nečekaně velká")
    return r, data


def _airos_login(conn: http.client.HTTPConnection, host: str, user: str, password: str) -> dict:
    r, _ = _read(conn, "POST", "/api/auth", urlencode({"username": user, "password": password}),
                 {"Content-Type": "application/x-www-form-urlencoded", "X-Requested-With": "XMLHttpRequest",
                  "Origin": f"https://{host}", "Referer": f"https://{host}/"})
    if r.status in (401, 403):
        raise AuthFailed("zařízení odmítlo jméno nebo heslo")
    if r.status == 404:
        raise ExtError("zařízení nemá rozhraní airOS 8 (starší airOS zatím neumíme)")
    if r.status != 200:
        raise ExtError(f"přihlášení do airOS skončilo stavem {r.status}")
    cookies = [c.split(";", 1)[0].strip() for c in (r.headers.get_all("Set-Cookie") or [])]
    if not cookies:
        raise ExtError("airOS po přihlášení nevrátil relaci")
    return {"cookie": "; ".join(cookies), "csrf": r.getheader("X-CSRF-ID") or ""}


def airos_status(host: str, port: int, user: str, password: str, fingerprint: str, *, cache_key: str | None = None,
                 timeout: float = TIMEOUT, connect: Any = None) -> dict:
    """Logs in and returns /status.cgi as a dictionary. `connect` is for tests (returns a ready connection)."""
    conn = connect() if connect else _PinnedConnection(host, port, fingerprint, timeout)
    try:
        sess = _sessions.get(cache_key) if cache_key else None
        for attempt in (0, 1):
            fresh = sess is None
            if fresh:
                sess = _airos_login(conn, host, user, password)
            hdr = {"Cookie": sess["cookie"], "X-Requested-With": "XMLHttpRequest", "Referer": f"https://{host}/"}
            if sess["csrf"]:
                hdr["X-CSRF-ID"] = sess["csrf"]
            r, data = _read(conn, "GET", "/status.cgi", headers=hdr)
            if r.status == 200:
                break
            if fresh or attempt:
                raise ExtError(f"airOS na dotaz na stav odpověděl {r.status}")
            sess = None                    # the session from last time expired – log in again
        try:
            st = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            raise ExtError("airOS nevrátil stav ve čitelné podobě (vypršelé přihlášení?)") from None
        if not isinstance(st, dict) or not isinstance(st.get("host"), dict):
            raise ExtError("odpověď nevypadá jako stav airOS")
        if cache_key:
            _sessions[cache_key] = sess
        # The radio's bridge MAC address table: for each address the side (cable × air). By it the map recognizes what is behind
        # the link. It is extra – when the device does not return it, the state applies without it.
        try:
            r2, d2 = _read(conn, "GET", "/brmacs.cgi?brmacs=y", headers=hdr)
            j = json.loads(d2.decode("utf-8", "replace")) if r2.status == 200 else None
            if isinstance(j, dict) and isinstance(j.get("brmacs"), list):
                st["_brmacs"] = j["brmacs"][:4 * MAX_FDB]
        except (ValueError, OSError, ssl.SSLError, http.client.HTTPException, ExtError):
            pass
        return st
    except PinMismatch:
        raise ExtError("zařízení má jiný certifikát, než jaký je připnutý – přihlašovací údaje se neposlaly") from None
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        _sessions.pop(cache_key or "", None)
        raise ExtError(f"zařízení neodpovídá ({type(e).__name__})") from None
    except ExtError:
        _sessions.pop(cache_key or "", None)
        raise
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _i(v: Any) -> int | None:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _fw(v: Any) -> str:
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", str(v or ""))       # 'v8.7.22' i 'WA.ar934x.v8.7.25.48568.260730.1010'
    return m.group(1) if m else ""


def _mac(v: Any) -> str:
    s = str(v or "").upper()
    return s if re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", s) else ""


def _eth(e: dict | None, st: dict | None = None) -> dict | None:
    if not isinstance(e, dict):
        return None
    st = st if isinstance(st, dict) else e
    return {"speed": _i(st.get("speed")), "duplex": bool(st.get("duplex")), "plugged": bool(st.get("plugged")),
            "cable_len": _i(st.get("cable_len")), "rx_errors": _i(st.get("rx_errors")), "tx_errors": _i(st.get("tx_errors"))}


def normalize(st: dict) -> dict:
    """airOS state (/status.cgi) → our form. Signals in dBm, capacities in kb/s, times in seconds.

    `signal` is always what the given device hears; `signal_expect` the value airOS expects for that distance and power.
    airOS gives the expectation per direction (dl = AP → station, ul = station → AP), so it is flipped by role."""
    host = st.get("host") if isinstance(st.get("host"), dict) else {}
    w = st.get("wireless") if isinstance(st.get("wireless"), dict) else {}
    raw_mode = str(w.get("mode") or "")
    mode = "ap" if raw_mode.startswith("ap") else "sta" if raw_mode.startswith("sta") else raw_mode[:10]
    ifs = [i for i in (st.get("interfaces") or []) if isinstance(i, dict)]
    by = {str(i.get("ifname")): i for i in ifs}
    eth0 = by.get("eth0")
    ip = next((str((i.get("status") or {}).get("ipaddr")) for i in ifs
               if (i.get("status") or {}).get("ipaddr") not in (None, "", "0.0.0.0")), "")
    own = _mac((by.get("ath0") or {}).get("hwaddr"))
    links = []
    for s in (w.get("sta") or []):
        if not isinstance(s, dict):
            continue
        rem = s.get("remote") if isinstance(s.get("remote"), dict) else {}
        am = s.get("airmax") if isinstance(s.get("airmax"), dict) else {}
        dl_e, ul_e = _i(s.get("dl_signal_expect")), _i(s.get("ul_signal_expect"))
        re0 = (rem.get("ethlist") or [None])[0]
        links.append({
            "peer_mac": _mac(s.get("mac")), "peer_ip": str((rem.get("ipaddr") or [s.get("lastip") or ""])[0] or ""),
            "peer_name": str(rem.get("hostname") or "")[:100], "peer_model": str(rem.get("platform") or "")[:100],
            "peer_fw": _fw(rem.get("version")),
            "peer_mode": "ap" if str(rem.get("mode") or "").startswith("ap") else "sta",
            "signal": _i(s.get("signal")), "signal_expect": ul_e if mode == "ap" else dl_e,
            "remote_signal": _i(rem.get("signal")), "remote_expect": dl_e if mode == "ap" else ul_e,
            "noise": _i(s.get("noisefloor")), "remote_noise": _i(rem.get("noisefloor")),
            "cap_dl": _i(am.get("dl_capacity")), "cap_ul": _i(am.get("ul_capacity")),
            "cap_dl_expect": _i(s.get("dl_capacity_expect")), "cap_ul_expect": _i(s.get("ul_capacity_expect")),
            "score_dl": _i(s.get("dl_linkscore")), "score_ul": _i(s.get("ul_linkscore")),
            "uptime": _i(s.get("uptime")), "distance": _i(s.get("distance")),
            "peer": {"cpu": _i(rem.get("cpuload")), "mem_free": _i(rem.get("freeram")), "mem_total": _i(rem.get("totalram")),
                     "uptime": _i(rem.get("uptime")), "power_time": _i(rem.get("power_time")),
                     "txpower": _i(rem.get("tx_power")), "antenna_gain": _i(rem.get("antenna_gain")),
                     "eth": _eth(re0)}})
    # MAC address table: {MAC: [times on the cable, times on the air]} – the same address can be elsewhere in each bridge
    # (VLAN), the device's side is then decided by the majority (extdev.placements)
    fdb: dict[str, list[int]] = {}
    for e in st.get("_brmacs") or []:
        if not isinstance(e, dict):
            continue
        m, port = _mac(e.get("hwaddr")), str(e.get("port") or "")
        side = 0 if port.startswith("eth") else 1 if port.startswith(("ath", "wifi")) else None
        if m and side is not None and (m in fdb or len(fdb) < MAX_FDB):
            fdb.setdefault(m, [0, 0])[side] += 1
    return {
        "fdb": fdb,
        "name": str(host.get("hostname") or "")[:100], "model": str(host.get("devmodel") or "")[:100],
        "fw": _fw(host.get("fwversion")), "mode": mode, "ptp": "ptp" in raw_mode,
        "essid": str(w.get("essid") or "")[:64], "freq": _i(w.get("frequency")), "chanbw": _i(w.get("chanbw")),
        "noise": _i(w.get("noisef")), "txpower": _i(w.get("txpower")), "antenna_gain": _i(w.get("antenna_gain")),
        "distance": _i(w.get("distance")), "use": _i((w.get("polling") or {}).get("use")),
        "uptime": _i(host.get("uptime")), "power_time": _i(host.get("power_time")), "cpu": _i(host.get("cpuload")),
        "mem_free": _i(host.get("freeram")), "mem_total": _i(host.get("totalram")),
        "ip": ip, "mac": own or _mac(w.get("apmac")), "ap_mac": _mac(w.get("apmac")),
        "macs": sorted({m for m in (_mac(i.get("hwaddr")) for i in ifs) if m}),
        "eth": _eth(eth0, (eth0 or {}).get("status")), "links": links}


# --- SNMP -----------------------------------------------------------------------------------------------------

_SYS = "1.3.6.1.2.1.1"
_IF = "1.3.6.1.2.1.2.2.1"
_IFX = "1.3.6.1.2.1.31.1.1.1"
_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"        # BRIDGE-MIB dot1dTpFdbPort: MAC → bridge port number
_BASE_PORT_IF = "1.3.6.1.2.1.17.1.4.1.2"    # dot1dBasePortIfIndex: bridge port number → ifIndex
_IF_COLS = {"descr": 2, "speed": 5, "mac": 6, "admin": 7, "oper": 8, "in": 10, "in_err": 14, "out": 16, "out_err": 20}
_IFX_COLS = {"name": 1, "in_hc": 6, "out_hc": 10, "high_speed": 15, "alias": 18}


def snmp_read(host: str, port: int, community: str, version: int, tpl: dict | None, timeout: float = 2.0,
              budget: float = 45.0, retries: int = 3) -> dict:
    """Reads system data, by the template ports (IF-MIB) and values. Returns raw data for `normalize_snmp`.

    Without an answer to the system data the device is unreachable (an exception). Further parts (ports, MAC address
    table, template values) are read each separately: when one fails, the others apply and `failed` says which is
    missing – `normalize_snmp` then takes the last known state for it. The device does not drop out because of one
    failed table.
    `retries`: regular polling is patient (3 retries), a test from the form only one, so the person does not wait."""
    c = snmp.Snmp(host, port, community, version, timeout=timeout, retries=retries, budget=budget)
    t0 = time.monotonic()
    try:
        try:
            sysv = c.get([f"{_SYS}.{i}.0" for i in (1, 2, 3, 4, 5, 6)])
        except snmp.Timeout as e:
            raise NoAnswer(str(e)) from None
        except snmp.SnmpError as e:
            raise ExtError(str(e)) from None
        if not sysv:
            raise ExtError("zařízení na SNMP odpovědělo, ale nevrátilo ani systémové údaje")
        out: dict[str, Any] = {"sys": {k: sysv.get(f"{_SYS}.{i}.0") for k, i in
                                       (("descr", 1), ("object_id", 2), ("uptime", 3), ("contact", 4), ("name", 5), ("location", 6))},
                               "failed": []}

        def part(name: str, read: Any) -> None:
            try:
                read()
            except (snmp.SnmpError, ValueError) as e:
                out["failed"].append(name)
                log.info("SNMP %s: %s se nepodařilo přečíst: %s", host, name, e)

        def ports() -> None:
            # ifXTable even over v1: the standard does not allow 64-bit counters there, but e.g. SwOS returns them – whoever lacks them
            # answers empty and the 32-bit ones are used
            ifs: dict[str, dict] = {}
            for idx, row in c.table({k: f"{_IF}.{col}" for k, col in _IF_COLS.items()}, MAX_IFS).items():
                ifs.setdefault(idx, {}).update(row)
            try:
                for idx, row in c.table({k: f"{_IFX}.{col}" for k, col in _IFX_COLS.items()}, MAX_IFS).items():
                    ifs.setdefault(idx, {}).update(row)
            except snmp.SnmpError:
                pass                                    # the extended table is extra; the basic one is enough without it
            out["ifs"] = ifs

        def table_fdb() -> None:
            # the switch's MAC address table (SwOS has it too): what is behind which port – by it the map can place it
            base_if = {o.rsplit(".", 1)[1]: v for o, v in c.walk(_BASE_PORT_IF, MAX_IFS) if isinstance(v, int)}
            fdb: dict[str, int] = {}
            for o, v in c.walk(_FDB_PORT, MAX_FDB):
                arcs = o[len(_FDB_PORT) + 1:].split(".")
                if len(arcs) == 6 and isinstance(v, int) and v > 0:
                    fdb[":".join(f"{int(a):02X}" for a in arcs)] = base_if.get(str(v), v)
            out["fdb"] = fdb

        def values() -> None:
            out["values"] = c.get([it["oid"] for it in tpl["items"]])

        if tpl and tpl["ports"]:
            part("ports", ports)
            part("fdb", table_fdb)
        if tpl and tpl["items"]:
            part("values", values)
        out["stats"] = {"requests": c.requests, "lost": c.lost, "ms": round((time.monotonic() - t0) * 1000)}
        return out
    finally:
        c.close()


def normalize_snmp(raw: dict, tpl: dict | None, prev: dict | None = None, now: float | None = None) -> dict:
    """Raw SNMP data → our form. Traffic rates are computed from the counter difference against the previous poll (`prev`);
    a wrapped 32-bit counter is compensated, after a device restart the rate is skipped once."""
    now = time.time() if now is None else now
    s = raw.get("sys") or {}
    up = _i(s.get("uptime"))
    partial = [str(x) for x in raw.get("failed") or []]
    failed = partial if prev else []                             # without a previous state there is nothing to replace it with
    old = {str(i.get("index")): i for i in ((prev or {}).get("ifs") or [])}
    dt = now - prev["at"] if prev and prev.get("at") is not None else None
    rebooted = prev is not None and up is not None and (prev.get("uptime") or 0) > up / 100
    ifs = []
    for idx, r in sorted((raw.get("ifs") or {}).items(), key=lambda kv: _i(kv[0]) or 0)[:MAX_IFS]:
        hc = r.get("in_hc") is not None and r.get("out_hc") is not None
        cin, cout = (r.get("in_hc"), r.get("out_hc")) if hc else (r.get("in"), r.get("out"))
        mod = 2 ** 64 if hc else 2 ** 32
        o = old.get(str(idx))
        rate = {"rx_bps": None, "tx_bps": None}
        if o and dt and 20 <= dt <= 900 and not rebooted and o.get("hc") == hc:
            for key, new, was in (("rx_bps", cin, o.get("in")), ("tx_bps", cout, o.get("out"))):
                if isinstance(new, int) and isinstance(was, int):
                    rate[key] = round(((new - was) % mod) * 8 / dt)
        hs = _i(r.get("high_speed"))
        cap = hs * 1_000_000 if hs else _i(r.get("speed"))
        for key in ("rx_bps", "tx_bps"):
            # more than the port can carry is a faulty counter (some firmwares return nonsense in 64-bit values) – rather nothing
            if rate[key] is not None and cap and rate[key] > cap * 1.5:
                rate[key] = None
        ifs.append({"index": _i(idx), "name": (snmp.text(r.get("name")) or snmp.text(r.get("descr")) or str(idx))[:64],
                    "alias": snmp.text(r.get("alias"))[:64], "up": r.get("oper") == 1, "admin": r.get("admin") != 2,
                    "speed": hs * 1_000_000 if hs else _i(r.get("speed")), "mac": snmp.mac(r.get("mac")),
                    "in": cin if isinstance(cin, int) else None, "out": cout if isinstance(cout, int) else None, "hc": hc,
                    "in_err": _i(r.get("in_err")), "out_err": _i(r.get("out_err")), **rate})
    if "ports" in failed:
        # the ports could not be read: the last known ones apply, without counters (the next rate would come out wrong from them)
        ifs = [dict(i, **{"in": None, "out": None, "rx_bps": None, "tx_bps": None}) for i in prev.get("ifs") or []]
    values = []
    for it in (tpl or {}).get("items") or []:
        v = (raw.get("values") or {}).get(it["oid"])
        val: Any = None
        state = "missing"
        if isinstance(v, int) and not isinstance(v, bool):
            val = round(v * (it.get("scale") or 1), 3)
            lo, hi = it.get("min"), it.get("max")
            state = "warn" if (lo is not None and val < lo) or (hi is not None and val > hi) else "ok"
        elif v is not None:
            txt = snmp.text(v)[:80]
            try:
                val = round(float(txt) * (it.get("scale") or 1), 3)
                lo, hi = it.get("min"), it.get("max")
                state = "warn" if (lo is not None and val < lo) or (hi is not None and val > hi) else "ok"
            except ValueError:
                val, state = txt, "ok"
        values.append({"label": it["label"], "oid": it["oid"], "unit": it.get("unit") or "", "value": val, "state": state,
                       "min": it.get("min"), "max": it.get("max")})
    if "values" in failed:
        values = prev.get("values") or values
    fdb: dict[str, list[str]] = {}
    for m, port in sorted((raw.get("fdb") or {}).items())[:MAX_FDB]:
        fdb.setdefault(str(port), []).append(m)
    if "fdb" in failed:
        fdb = prev.get("fdb") or {}
    return {"partial": partial, "stats": raw.get("stats"), "fdb": fdb, "name": snmp.text(s.get("name"))[:100], "descr": snmp.text(s.get("descr"))[:200],
            "object_id": snmp.text(s.get("object_id"))[:120], "location": snmp.text(s.get("location"))[:100],
            "uptime": up // 100 if up is not None else None, "at": now, "mode": "snmp", "ptp": False, "links": [],
            "macs": sorted({i["mac"] for i in ifs if i["mac"]}), "ifs": ifs, "values": values,
            "template": {"id": tpl["id"], "vendor": tpl["vendor"], "model": tpl["model"], "version": tpl["version"]} if tpl else None}


# --- storage and management -----------------------------------------------------------------------------------------


def _ctx(ext_id: Any) -> bytes:
    return f"ext:{ext_id}:password".encode()


def _password(box: SecretBox, row: dict) -> str:
    sealed = SealedSecret(bytes(row["wrapped_key"]), bytes(row["ciphertext"]), row["key_version"])
    return box.open(sealed, _ctx(row["id"])).decode()


def _creds(kind: Any, username: Any, password: Any) -> tuple[str, str]:
    if kind not in KINDS:
        raise ServiceError("neznámý druh cizího zařízení")
    user, pw = str(username or "").strip(), str(password or "")
    if kind == "snmp":
        if not pw or len(pw) > 100:
            raise ServiceError("vyplň community")
        return "", pw
    if not user or len(user) > 100 or not pw or len(pw) > 200:
        raise ServiceError("vyplň uživatele a heslo")
    return user, pw


def _snmp_version(v: Any) -> int:
    if str(v) not in ("1", "2"):
        raise ServiceError("verze SNMP musí být 1 nebo 2 (v2c)")
    return int(v)


def _template(db: Database, template_id: Any) -> dict:
    try:
        tid = str(uuid.UUID(str(template_id)))
    except ValueError:
        raise ServiceError("vyber šablonu SNMP") from None
    with operator_scope(db) as tx:
        t = snmptpl.get(tx, tid)
    if not t:
        raise ServiceError("vybraná šablona SNMP neexistuje")
    return t


def _snmp_summary(d: dict) -> dict:
    return {"name": d["name"], "descr": d["descr"], "object_id": d["object_id"], "uptime": d["uptime"],
            "ports": len(d["ifs"]), "ports_up": sum(1 for i in d["ifs"] if i["up"]),
            "values": [{"label": v["label"], "value": v["value"], "unit": v["unit"], "state": v["state"]} for v in d["values"]]}


def probe_snmp(db: Database, address: Any, community: Any, version: Any, template_id: Any = None, *,
               tenant_id: Any, site_id: Any, settings: Any = None) -> dict:
    """SNMP test before adding: what is at the address, which template fits it and what it would return by the selected template."""
    _, comm = _creds("snmp", "", community)
    ver = _snmp_version(version)
    host, port = parse_address(address, PORTS["snmp"])
    _site_checked(db, tenant_id, site_id, host, settings)
    tpls = snmptpl.listing(db)
    tpl = _template(db, template_id) if template_id else None
    try:
        bare = normalize_snmp(snmp_read(host, port, comm, ver, None, retries=1), None)
    except NoAnswer:
        # No answer is often just another version: some devices (SwOS, airOS) only do v1, others only v2c. Try the other one.
        other = 1 if ver == 2 else 2
        try:
            bare = normalize_snmp(snmp_read(host, port, comm, other, None, retries=1), None)
        except NoAnswer:
            raise NoAnswer("zařízení na SNMP neodpovídá na v1 ani v2c – zkontroluj community, jestli je SNMP zapnuté "
                           "a jestli ho firewall pustí z adresy controlleru") from None
        ver = other
    generic = False
    if tpl is None:
        sug = snmptpl.suggest(tpls, bare["object_id"])
        tpl = next((t for t in tpls if t["id"] == sug), None)
        if tpl is None:
            # no template fits the device (Cisco, HP, …): the generic built-in one – every switch can do ports and system from IF-MIB
            tpl = next((t for t in tpls if t.get("builtin") and not t.get("match_oid") and t.get("ports")), None)
            generic = tpl is not None
    d = normalize_snmp(snmp_read(host, port, comm, ver, tpl, retries=1), tpl) if tpl else bare
    return {"summary": _snmp_summary(d), "template": tpl["id"] if tpl else None, "generic": generic, "snmp_version": ver}


def probe(kind: Any, address: Any, username: Any, password: Any, fingerprint: Any = None, *, db: Database,
          tenant_id: Any, site_id: Any, settings: Any = None) -> dict:
    """Test before adding. Without a fingerprint it only reads the certificate and returns its fingerprint for confirmation
    (the password is not sent); with a confirmed fingerprint it logs in and returns what is at the address."""
    if kind == "snmp":
        raise ServiceError("zkouška SNMP jde přes probe_snmp")
    user, pw = _creds(kind, username, password)
    host, port = parse_address(address)
    _site_checked(db, tenant_id, site_id, host, settings)
    got = fetch_fingerprint(host, port)
    if not fingerprint:
        return {"need_pin": True, "fingerprint": got, "fingerprint_pretty": pretty_fp(got)}
    if normalize_fp(str(fingerprint)) != got:
        raise ExtError("certifikát zařízení se mezitím změnil – zkontroluj otisk znovu")
    d = normalize(airos_status(host, port, user, pw, got))
    return {"need_pin": False, "fingerprint": got, "fingerprint_pretty": pretty_fp(got), "summary": _summary(d)}


def _summary(d: dict) -> dict:
    return {"name": d["name"], "model": d["model"], "fw": d["fw"], "mode": d["mode"], "essid": d["essid"],
            "peers": [{"name": ln["peer_name"], "ip": ln["peer_ip"]} for ln in d["links"]]}


def add(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, kind: Any, address: Any, username: Any,
        password: Any, fingerprint: Any, *, snmp_version: Any = None, template_id: Any = None, user_id: Any = None,
        ip: str | None = None, settings: Any = None) -> dict:
    """Adds a foreign device; it must answer right now. airOS: the certificate fingerprint must be confirmed (probe).
    SNMP: `password` is the community, plus the version and the template."""
    user, pw = _creds(kind, username, password)
    host, port = parse_address(address, PORTS[kind])
    addr = format_address(host, port, PORTS[kind])
    fp, ver, tpl = None, None, None
    if kind == "snmp":
        ver, tpl = _snmp_version(snmp_version), _template(db, template_id)
    else:
        fp = normalize_fp(str(fingerprint or ""))
        if not _FP.match(fp):
            raise ServiceError("chybí potvrzený otisk certifikátu")
    _site_checked(db, tenant_id, site_id, host, settings)
    with tenant_scope(db, tenant_id) as tx:
        if tx.fetchone("SELECT 1 FROM ext_device WHERE site_id = %(s)s AND address = %(a)s", {"s": str(site_id), "a": addr}):
            raise ServiceError("tahle adresa už v lokalitě je")
    if kind == "snmp":
        d = normalize_snmp(snmp_read(host, port, pw, ver, tpl, retries=1), tpl)
    else:
        d = normalize(airos_status(host, port, user, pw, fp))
    eid = str(uuid.uuid4())
    sealed = box.seal(pw.encode(), _ctx(eid))
    with tenant_scope(db, tenant_id) as tx:
        tx.execute(
            """INSERT INTO ext_device (id, tenant_id, site_id, kind, address, username, wrapped_key, ciphertext, key_version,
                                       cert_fp, snmp_version, template_id, name, state, data, polled_at, seen_at, created_by)
               VALUES (%(i)s, %(t)s, %(s)s, %(k)s, %(a)s, %(u)s, %(w)s, %(c)s, %(v)s, %(fp)s, %(sv)s, %(tp)s, %(n)s, 'ok',
                       %(d)s, now(), now(), %(by)s)""",
            {"i": eid, "t": str(tenant_id), "s": str(site_id), "k": kind, "a": addr, "u": user or None, "w": sealed.wrapped_key,
             "c": sealed.ciphertext, "v": sealed.key_version, "fp": fp, "sv": ver, "tp": tpl["id"] if tpl else None,
             "n": d["name"] or addr, "d": d, "by": str(user_id) if user_id else None})
        after = {"kind": kind, "address": addr, "name": d["name"]}
        after.update({"snmp_version": ver, "template": f"{tpl['vendor']} {tpl['model']} v{tpl['version']}"} if tpl else {"username": user})
        audit(tx, "extdev.add", tenant_id=tenant_id, user_id=user_id, target=f"ext:{eid}", after=after, ip=ip)
    return {"id": eid, "summary": _snmp_summary(d) if kind == "snmp" else _summary(d)}


def _update_snmp(db: Database, box: SecretBox, tenant_id: Any, row: dict, community: Any, version: Any, template_id: Any,
                 user_id: Any, ip: str | None) -> dict:
    comm = str(community or "") or _password(box, row)
    _, comm = _creds("snmp", "", comm)
    ver = _snmp_version(version) if version else row["snmp_version"]
    tpl = _template(db, template_id or row["template_id"])
    host, port = parse_address(row["address"], PORTS["snmp"])
    d = normalize_snmp(snmp_read(host, port, comm, ver, tpl, retries=1), tpl)
    sealed = box.seal(comm.encode(), _ctx(row["id"]))
    with tenant_scope(db, tenant_id) as tx:
        tx.execute(
            """UPDATE ext_device SET wrapped_key = %(w)s, ciphertext = %(c)s, key_version = %(v)s, snmp_version = %(sv)s,
                      template_id = %(tp)s, state = 'ok', error = NULL, fails = 0, data = %(d)s, name = %(n)s,
                      polled_at = now(), seen_at = now() WHERE id = %(i)s""",
            {"w": sealed.wrapped_key, "c": sealed.ciphertext, "v": sealed.key_version, "sv": ver, "tp": tpl["id"], "d": d,
             "n": d["name"] or row["address"], "i": str(row["id"])})
        audit(tx, "extdev.update", tenant_id=tenant_id, user_id=user_id, target=f"ext:{row['id']}",
              before={"snmp_version": row["snmp_version"], "template_id": str(row["template_id"])},
              after={"snmp_version": ver, "template": f"{tpl['vendor']} {tpl['model']} v{tpl['version']}",
                     "community_changed": bool(community)}, ip=ip)
    return {"need_pin": False, "ok": True}


def update(db: Database, box: SecretBox, tenant_id: Any, ext_id: Any, *, username: Any = None, password: Any = None,
           fingerprint: Any = None, snmp_version: Any = None, template_id: Any = None, user_id: Any = None,
           ip: str | None = None, settings: Any = None) -> dict:
    """Access change. airOS: a new name/password and/or accepting a new certificate – without `fingerprint` it returns the
    fingerprint the device offers now for confirmation; it is stored only with it and after a successful login. SNMP:
    community, version, template."""
    with tenant_scope(db, tenant_id) as tx:
        row = tx.fetchone("""SELECT id, site_id, kind, address, username, wrapped_key, ciphertext, key_version, cert_fp,
                                    snmp_version, template_id FROM ext_device WHERE id = %(i)s""", {"i": str(ext_id)})
        nets = site_networks(tx, row["site_id"]) if row else []
    if not row:
        raise NotFound("cizí zařízení neexistuje")
    check_site_address(parse_address(row["address"], PORTS[row["kind"]])[0], nets, blocked_networks(settings))
    if row["kind"] == "snmp":
        return _update_snmp(db, box, tenant_id, row, password, snmp_version, template_id, user_id, ip)
    host, port = parse_address(row["address"])
    got = fetch_fingerprint(host, port)
    if not fingerprint:
        return {"need_pin": True, "fingerprint": got, "fingerprint_pretty": pretty_fp(got), "changed": got != row["cert_fp"]}
    if normalize_fp(str(fingerprint)) != got:
        raise ExtError("certifikát zařízení se mezitím změnil – zkontroluj otisk znovu")
    user = str(username or "").strip() or row["username"]
    pw = str(password or "") or _password(box, row)
    user, pw = _creds(row["kind"], user, pw)
    d = normalize(airos_status(host, port, user, pw, got))
    sealed = box.seal(pw.encode(), _ctx(row["id"]))
    _sessions.pop(str(row["id"]), None)
    with tenant_scope(db, tenant_id) as tx:
        tx.execute(
            """UPDATE ext_device SET username = %(u)s, wrapped_key = %(w)s, ciphertext = %(c)s, key_version = %(v)s,
                      cert_fp = %(fp)s, state = 'ok', error = NULL, fails = 0, data = %(d)s, name = %(n)s,
                      polled_at = now(), seen_at = now() WHERE id = %(i)s""",
            {"u": user, "w": sealed.wrapped_key, "c": sealed.ciphertext, "v": sealed.key_version, "fp": got, "d": d,
             "n": d["name"] or row["address"], "i": str(row["id"])})
        audit(tx, "extdev.update", tenant_id=tenant_id, user_id=user_id, target=f"ext:{row['id']}",
              before={"username": row["username"], "cert_fp": row["cert_fp"]},
              after={"username": user, "cert_fp": got, "password_changed": bool(password)}, ip=ip)
    return {"need_pin": False, "ok": True}


def remove(tx: Tx, tenant_id: Any, ext_id: Any, *, user_id: Any = None, ip: str | None = None) -> None:
    r = tx.fetchone("DELETE FROM ext_device WHERE id = %(i)s RETURNING name, address, kind", {"i": str(ext_id)})
    if not r:
        raise NotFound("cizí zařízení neexistuje")
    _sessions.pop(str(ext_id), None)
    audit(tx, "extdev.remove", tenant_id=tenant_id, user_id=user_id, target=f"ext:{ext_id}",
          before={"name": r["name"], "address": r["address"], "kind": r["kind"]}, ip=ip)


# --- regular polls ----------------------------------------------------------------------------------------

_last_retention = float("-inf")


def remember_fdb(prev: Any, d: dict, managed: set[str], now: float) -> dict:
    """Topology memory: for MAC addresses of managed devices it keeps where the foreign device last saw them
    ({MAC: {"p": port | [cable, air], "t": time}}), for `FDB_KEEP_DAYS` days. The MAC address table forgets after a few
    minutes without traffic and sometimes is not read whole – the map must not rearrange because of that. A new
    observation overwrites an older one, so a reconnected device moves in the map right away."""
    keep = {m: v for m, v in (prev if isinstance(prev, dict) else {}).items()
            if isinstance(v, dict) and now - (v.get("t") or 0) <= FDB_KEEP_DAYS * 86400 and m in managed}
    fdb = d.get("fdb") or {}
    if d.get("mode") == "snmp":
        for port, macs in fdb.items():
            for m in macs:
                if m in managed:
                    keep[m] = {"p": str(port), "t": int(now)}
    else:
        for m, cnt in fdb.items():
            if m in managed and isinstance(cnt, list) and len(cnt) == 2 and cnt[0] != cnt[1]:
                keep[m] = {"p": [int(cnt[0]), int(cnt[1])], "t": int(now)}
    return keep


def _managed_macs(tx: Tx, site_id: Any) -> dict[str, str]:
    """MAC addresses of the interfaces of the site's managed devices → device."""
    owner: dict[str, str] = {}
    for r in tx.fetchall(
            """SELECT d.id, i.data FROM device d JOIN device_inventory i ON i.device_id = d.id AND i.section = 'interfaces'
               WHERE d.site_id = %(s)s AND d.state IN ('adopted', 'offline')""", {"s": str(site_id)}):
        for i in r["data"] if isinstance(r["data"], list) else []:
            if isinstance(i, dict) and i.get("mac-address"):
                owner[str(i["mac-address"]).upper()] = str(r["id"])
    return owner


def _store(tx: Tx, row: dict, d: dict | None, err: str | None) -> None:
    if d is not None and row.get("site_id"):
        d["fdb_keep"] = remember_fdb((row.get("data") or {}).get("fdb_keep"), d, set(_managed_macs(tx, row["site_id"])), time.time())
    if d is None:
        tx.execute("""UPDATE ext_device SET state = 'error', error = %(e)s, fails = fails + 1, polled_at = now()
                      WHERE id = %(i)s""", {"e": (err or "")[:300], "i": str(row["id"])})
        return
    lost = bool(d["ptp"] and not d["links"])
    tx.execute(
        """UPDATE ext_device SET state = 'ok', error = NULL, fails = 0, data = %(d)s, name = %(n)s, polled_at = now(),
                  seen_at = now(), link_lost = CASE WHEN %(lost)s THEN coalesce(link_lost, now()) ELSE NULL END
           WHERE id = %(i)s""", {"d": d, "n": d["name"] or row["address"], "lost": lost, "i": str(row["id"])})
    if d.get("mode") == "ap" and row.get("site_id"):
        # transmitter clients (PtMP): who is connected now – the basis for "client dropped off"
        from . import ptmp

        ptmp.seen(tx, row["tenant_id"], row["site_id"], f"ext:{row['id']}",
                  [{"mac": ln["peer_mac"], "name": ln.get("peer_name")} for ln in d["links"]])
    samples = [(ln["peer_mac"], True, ln["signal"], ln["remote_signal"], ln["cap_dl"], ln["cap_ul"]) for ln in d["links"]]
    if lost:
        old = (row.get("data") or {}).get("links") or []
        samples = [((old[0].get("peer_mac") if old else "") or "", False, None, None, None, None)]
    for mac, up, sig, rsig, dl, ul in samples:
        tx.execute(
            """INSERT INTO ext_sample (tenant_id, ext_id, peer_mac, up, signal, signal_remote, cap_dl, cap_ul)
               SELECT %(t)s::uuid, %(i)s::uuid, %(m)s::varchar, %(up)s::boolean, %(s)s::smallint, %(r)s::smallint,
                      %(dl)s::integer, %(ul)s::integer
               WHERE NOT EXISTS (SELECT 1 FROM ext_sample x WHERE x.ext_id = %(i)s::uuid AND x.peer_mac = %(m)s::varchar
                                 AND x.at > now() - make_interval(secs => %(gap)s) AND x.up = %(up)s::boolean)""",
            {"t": str(row["tenant_id"]), "i": str(row["id"]), "m": mac, "up": up, "s": sig, "r": rsig, "dl": dl, "ul": ul,
             "gap": SAMPLE_EVERY_MIN * 60 - 20})


def poll(db: Database, box: SecretBox, limit: int = 100, force: bool = False, fetch: Any = None) -> int:
    """Worker step: polls the devices whose turn it is. `fetch(row, password)` is for tests."""
    from concurrent.futures import ThreadPoolExecutor

    global _last_retention
    with operator_scope(db) as tx:
        rows = tx.fetchall(
            """SELECT id, tenant_id, site_id, kind, address, username, wrapped_key, ciphertext, key_version, cert_fp, data,
                      snmp_version, template_id
               FROM ext_device
               WHERE %(force)s OR polled_at IS NULL OR polled_at < now() - make_interval(secs => %(s)s)
               ORDER BY polled_at NULLS FIRST LIMIT %(n)s""", {"s": POLL_EVERY_S - 5, "n": limit, "force": force})
        tpls = {str(r["template_id"]): snmptpl.get(tx, r["template_id"]) for r in rows if r["template_id"]}
        site_nets = {str(sid): site_networks(tx, sid) for sid in {r["site_id"] for r in rows}}
        if time.monotonic() - _last_retention > 3600:
            _last_retention = time.monotonic()
            tx.execute("DELETE FROM ext_sample WHERE at < now() - make_interval(days => %(d)s)", {"d": SAMPLE_DAYS})
    if not rows:
        return 0

    def one(row: dict) -> bool:
        d, err = None, None
        try:
            pw = _password(box, row)
            host, port = parse_address(row["address"], PORTS[row["kind"]])
            # even a previously added device is polled only inside the site networks (network scanning fix, revision 12/2026)
            check_site_address(host, site_nets[str(row["site_id"])])
            if row["kind"] == "snmp":
                tpl = tpls.get(str(row["template_id"]))
                raw = fetch(row, pw) if fetch else snmp_read(host, port, pw, row["snmp_version"], tpl)
                d = normalize_snmp(raw, tpl, row.get("data"))
            else:
                st = fetch(row, pw) if fetch else airos_status(host, port, row["username"], pw, row["cert_fp"],
                                                               cache_key=str(row["id"]))
                d = normalize(st)
        except ServiceError as e:
            err = str(e)
        except Exception as e:                      # a broken response must not break the whole step; no details into the DB
            log.info("cizí zařízení %s: %s", row["id"], type(e).__name__)
            err = "dotaz na zařízení selhal"
        with tenant_scope(db, row["tenant_id"]) as tx:
            _store(tx, row, d, err)
        return d is not None

    with ThreadPoolExecutor(max_workers=8) as pool:
        return sum(pool.map(one, rows))


# --- reading for the UI and alerts --------------------------------------------------------------------------


def link_key(ap_mac: str, sta_mac: str) -> str:
    return f"{ap_mac.replace(':', '')}-{sta_mac.replace(':', '')}"


def _gap(sig: Any, exp: Any) -> int | None:
    return None if sig is None or exp is None else int(exp) - int(sig)


def _mem_pct(free: Any, total: Any) -> int | None:
    return round(100 * free / total) if free is not None and total else None


def _where(tx: Tx, site_id: Any, macs: list[str]) -> dict | None:
    """The MikroTik port on which the device is seen (by the MAC address in the site client overview)."""
    if not macs:
        return None
    r = tx.fetchone(
        """SELECT c.device_id, c.port, coalesce(nullif(d.identity, ''), d.serial) AS device
           FROM client c JOIN device d ON d.id = c.device_id
           WHERE c.site_id = %(s)s AND c.mac = ANY(string_to_array(%(m)s, ',')) AND c.port IS NOT NULL AND c.ssid IS NULL
           ORDER BY c.last_seen DESC LIMIT 1""", {"s": str(site_id), "m": ",".join(macs)})
    return {"device_id": str(r["device_id"]), "device": r["device"], "port": r["port"]} if r else None


def _end(d: dict, ln: dict, local: bool) -> dict:
    """One end of the link from the point of view of device `d`: its own (local), or the peer."""
    if local:
        return {"name": d["name"], "model": d["model"], "fw": d["fw"], "ip": d["ip"], "mac": d["mac"], "mode": d["mode"],
                "signal": ln["signal"], "expect": ln["signal_expect"], "gap": _gap(ln["signal"], ln["signal_expect"]),
                "txpower": d["txpower"], "antenna_gain": d["antenna_gain"], "uptime": d["uptime"],
                "power_time": d["power_time"], "cpu": d["cpu"], "mem_free": d["mem_free"], "mem_total": d["mem_total"],
                "eth": d["eth"]}
    p = ln["peer"]
    return {"name": ln["peer_name"], "model": ln["peer_model"], "fw": ln["peer_fw"], "ip": ln["peer_ip"],
            "mac": ln["peer_mac"], "mode": ln["peer_mode"], "signal": ln["remote_signal"], "expect": ln["remote_expect"],
            "gap": _gap(ln["remote_signal"], ln["remote_expect"]), "txpower": p["txpower"],
            "antenna_gain": p["antenna_gain"], "uptime": p["uptime"], "power_time": p["power_time"], "cpu": p["cpu"],
            "mem_free": p["mem_free"], "mem_total": p["mem_total"], "eth": p["eth"]}


def _usable(r: dict) -> bool:
    """The last known state is used even through one or two failed polls – the link does not disappear from the overview because of them."""
    return r["state"] == "ok" or (r["state"] == "error" and r["fails"] < FAILS_DOWN)


def build(rows: list[dict]) -> dict:
    """Composes links and findings from the stored states of one site's devices. Pure (no DB).

    rows: [{id, kind, address, name, state, error, fails, data, seen_at, polled_at, link_lost_min, fresh}]
    → {"links": [...], "findings": [...]}; a link seen from both ends is taken from the one that answers."""
    links: dict[str, dict] = {}
    for r in sorted(rows, key=lambda r: (r["state"] != "ok", (r.get("data") or {}).get("mode") != "ap", str(r["id"]))):
        d = r.get("data")
        if not d or not _usable(r):
            continue
        for ln in d.get("links") or []:
            ap_mac, sta_mac = (d["mac"], ln["peer_mac"]) if d["mode"] == "ap" else (ln["peer_mac"], d["mac"])
            if not ap_mac or not sta_mac:
                continue
            key = link_key(ap_mac, sta_mac)
            mine, other = _end(d, ln, True), _end(d, ln, False)
            if key in links:
                links[key]["ap" if d["mode"] == "ap" else "sta"]["ext_id"] = str(r["id"])
                continue
            ap, sta = (mine, other) if d["mode"] == "ap" else (other, mine)
            (ap if d["mode"] == "ap" else sta)["ext_id"] = str(r["id"])
            links[key] = {"key": key, "source": str(r["id"]), "source_mode": d["mode"], "source_peer": ln["peer_mac"],
                          "essid": d["essid"], "freq": d["freq"], "chanbw": d["chanbw"], "noise": d["noise"],
                          "distance": ln["distance"] if ln["distance"] is not None else d["distance"],
                          "cap_dl": ln["cap_dl"], "cap_ul": ln["cap_ul"], "cap_dl_expect": ln["cap_dl_expect"],
                          "cap_ul_expect": ln["cap_ul_expect"], "score_dl": ln["score_dl"], "score_ul": ln["score_ul"],
                          "uptime": ln["uptime"], "use": d["use"], "ap": ap, "sta": sta}
    out: list[dict] = []

    def add(code: str, severity: str, ext_id: str, subject: str, message: str, link: str | None = None) -> None:
        out.append({"code": code, "severity": severity, "ext_id": ext_id, "subject": subject[:200], "message": message,
                    "link": link})

    for r in rows:
        d = r.get("data") or {}
        name = r["name"] or r["address"]
        if r["state"] == "error" and r["fails"] >= FAILS_DOWN:
            add("down", "warning", str(r["id"]), name, f"cizí zařízení {name} ({r['address']}) neodpovídá: {r['error'] or '?'}")
            continue
        if r["state"] != "ok":
            continue
        if d.get("ptp") and not d.get("links") and (r.get("link_lost_min") or 0) >= LINK_LOST_MIN:
            add("link_down", "critical", str(r["id"]), name,
                f"bezdrátový spoj {d.get('essid') or name} je dole – {name} nemá připojenou protistranu")
        for v in d.get("values") or []:
            if v["state"] == "warn":
                lim = " – ".join(str(x).replace(".0", "") if x is not None else "…" for x in (v["min"], v["max"]))
                add("value", "warning", str(r["id"]), f"{name}: {v['label']}",
                    f"{name}: {v['label']} {v['value']} {v['unit']}".rstrip() + f" je mimo meze ({lim})")
    for ln in links.values():
        label = f"{ln['ap']['name'] or '?'} ↔ {ln['sta']['name'] or '?'}"
        gaps = [(e["name"], e["signal"], e["expect"], e["gap"]) for e in (ln["ap"], ln["sta"])
                if e["gap"] is not None and e["gap"] >= SIGNAL_GAP_DB]
        if gaps:
            txt = ", ".join(f"{n} {s} dBm (čeká se {x})" for n, s, x, _ in gaps)
            add("signal", "warning", ln["source"], label,
                f"spoj {ln['essid']} ({label}): signál o {max(g[3] for g in gaps)} dB horší, než má být – {txt}. "
                f"Zkontroluj namíření a volný výhled.", ln["key"])
        if ln["ap"]["fw"] and ln["sta"]["fw"] and ln["ap"]["fw"] != ln["sta"]["fw"]:
            add("firmware", "info", ln["source"], label,
                f"spoj {ln['essid']} ({label}): různý firmware na koncích – {ln['ap']['name']} {ln['ap']['fw']}, "
                f"{ln['sta']['name']} {ln['sta']['fw']}", ln["key"])
        for e in (ln["ap"], ln["sta"]):
            pct = _mem_pct(e["mem_free"], e["mem_total"])
            if pct is not None and pct < MEM_LOW_PCT:
                add("memory", "info", ln["source"], e["name"] or label,
                    f"{e['name']}: málo volné paměti ({round(e['mem_free'] / 1048576)} MB z "
                    f"{round(e['mem_total'] / 1048576)} MB)", ln["key"])
    lst = sorted(links.values(), key=lambda x: x["key"])
    # channels are compared per transmitter: the clients of one AP (PtMP) are one channel, not two interfering links
    radios: dict[str, dict] = {}
    for x in lst:
        radios.setdefault(x["ap"]["mac"] or x["key"], x)
    rl = list(radios.values())
    for i, a in enumerate(rl):
        for b in rl[i + 1:]:
            if a["freq"] and b["freq"] and abs(a["freq"] - b["freq"]) < ((a["chanbw"] or 20) + (b["chanbw"] or 20)) / 2:
                add("channel", "warning", a["source"], f"{a['essid']} / {b['essid']}",
                    f"spoje {a['essid']} a {b['essid']} vysílají na překrývajících se kanálech "
                    f"({a['freq']} MHz / {a['chanbw']} MHz a {b['freq']} MHz / {b['chanbw']} MHz) a ruší se. "
                    f"Přelaď jeden z nich nebo zuž kanál.", a["key"])
    for ln in lst:
        ln["findings"] = [f for f in out if f["link"] == ln["key"]]
    return {"links": lst, "findings": out}


_ROWS_SQL = """SELECT e.id, e.tenant_id, e.site_id, e.kind, e.address, e.username, e.name, e.state, e.error, e.fails, e.data,
                      e.seen_at, e.polled_at, e.cert_fp, e.created_at, e.snmp_version, e.template_id,
                      CASE WHEN e.link_lost IS NULL THEN NULL
                           ELSE (extract(epoch FROM now() - e.link_lost) / 60)::int END AS link_lost_min
               FROM ext_device e"""


def site_view(tx: Tx, site_id: Any) -> dict:
    """List of the site's foreign devices (including peers we know only from the other end), links and findings."""
    rows = tx.fetchall(_ROWS_SQL + " WHERE e.site_id = %(s)s ORDER BY e.name, e.address", {"s": str(site_id)})
    b = build(rows)
    known = {m for r in rows for m in ((r.get("data") or {}).get("macs") or [])}
    devices = []
    for r in rows:
        d = r.get("data") or {}
        ln = (d.get("links") or [None])[0]
        if r["kind"] == "snmp":
            t = d.get("template") or {}
            devices.append({
                "id": str(r["id"]), "kind": "snmp", "address": r["address"], "name": r["name"] or r["address"],
                "state": r["state"], "error": r["error"], "seen_at": r["seen_at"], "polled_at": r["polled_at"],
                "snmp_version": r["snmp_version"], "template_id": str(r["template_id"]),
                "template": t, "model": f"{t.get('vendor', '')} {t.get('model', '')}".strip() or None, "fw": None,
                "mode": "snmp", "essid": None, "ip": r["address"], "descr": d.get("descr"), "location": d.get("location"),
                "uptime": d.get("uptime"), "values": d.get("values") or [],
                "ifs": [dict({k: i.get(k) for k in ("index", "name", "alias", "up", "admin", "speed", "rx_bps", "tx_bps", "in_err", "out_err")},
                             hosts=len((d.get("fdb") or {}).get(str(i.get("index"))) or [])) for i in d.get("ifs") or []],
                "ports": len(d.get("ifs") or []), "ports_up": sum(1 for i in d.get("ifs") or [] if i.get("up")),
                "partial": d.get("partial") or [], "stats": d.get("stats"),
                "signal": None, "expect": None, "gap": None, "cap": None, "cap_expect": None, "link": None,
                "where": _where(tx, site_id, d.get("macs") or []), "via": None})
            continue
        devices.append({
            "id": str(r["id"]), "kind": r["kind"], "address": r["address"], "name": r["name"] or r["address"],
            "state": r["state"], "error": r["error"], "seen_at": r["seen_at"], "polled_at": r["polled_at"],
            "username": r["username"], "fingerprint": pretty_fp(r["cert_fp"]), "model": d.get("model"), "fw": d.get("fw"),
            "mode": d.get("mode"), "essid": d.get("essid"), "ip": d.get("ip") or r["address"],
            "signal": ln["signal"] if ln else None, "expect": ln["signal_expect"] if ln else None,
            "gap": _gap(ln["signal"], ln["signal_expect"]) if ln else None,
            "cap": (ln["cap_dl"] if d.get("mode") == "ap" else ln["cap_ul"]) if ln else None,
            "cap_expect": (ln["cap_dl_expect"] if d.get("mode") == "ap" else ln["cap_ul_expect"]) if ln else None,
            "link": next((x["key"] for x in b["links"] if str(r["id"]) in (x["ap"].get("ext_id"), x["sta"].get("ext_id"))), None),
            "where": _where(tx, site_id, d.get("macs") or []), "via": None})
    for x in b["links"]:
        for side in ("ap", "sta"):
            e = x[side]
            if e.get("ext_id") or e["mac"] in known:
                continue
            src = next((d for d in devices if d["id"] == x["source"]), None)
            devices.append({
                "id": None, "kind": "airos", "address": e["ip"], "name": e["name"] or e["mac"], "state": "ok", "error": None,
                "seen_at": src and src["seen_at"], "polled_at": src and src["polled_at"], "username": None,
                "fingerprint": None, "model": e["model"], "fw": e["fw"], "mode": e["mode"], "essid": x["essid"],
                "ip": e["ip"], "signal": e["signal"], "expect": e["expect"], "gap": e["gap"],
                "cap": x["cap_dl"] if side == "ap" else x["cap_ul"],
                "cap_expect": x["cap_dl_expect"] if side == "ap" else x["cap_ul_expect"],
                "link": x["key"], "where": _where(tx, site_id, [e["mac"]] if e["mac"] else []),
                "via": src and src["name"]})
    cache: dict[str, dict | None] = {}
    for x in b["links"]:
        for side in ("ap", "sta"):
            mac = x[side]["mac"]
            if mac not in cache:
                own = next((r for r in rows if mac and mac in ((r.get("data") or {}).get("macs") or [])), None)
                cache[mac] = _where(tx, site_id, (own["data"]["macs"] if own else [mac]) if mac else [])
            x[side]["where"] = cache[mac]
    return {"devices": devices, "links": b["links"], "findings": b["findings"]}


def link_detail(tx: Tx, site_id: Any, key: str, hours: int = 24) -> dict | None:
    """Link card: state of both ends, findings, the site's other links (for the diagram) and the signal course."""
    if not _KEY.match(str(key)):
        return None
    v = site_view(tx, site_id)
    ln = next((x for x in v["links"] if x["key"] == key), None)
    if not ln:
        return None
    bucket = max(SAMPLE_EVERY_MIN * 60, hours * 3600 // 288)
    rows = tx.fetchall(
        """SELECT to_timestamp(floor(extract(epoch FROM at) / %(b)s) * %(b)s) AS t, bool_and(up) AS up,
                  avg(signal) AS s, avg(signal_remote) AS r, avg(cap_dl) AS dl, avg(cap_ul) AS ul
           FROM ext_sample WHERE ext_id = %(i)s AND peer_mac = %(m)s AND at > now() - make_interval(hours => %(h)s)
           GROUP BY 1 ORDER BY 1""", {"i": ln["source"], "m": ln["source_peer"], "h": hours, "b": bucket})
    ap_local = ln["source_mode"] == "ap"
    f = lambda v: round(float(v), 1) if v is not None else None
    pts = [{"t": r["t"], "up": r["up"], "signal_ap": f(r["s"] if ap_local else r["r"]),
            "signal_sta": f(r["r"] if ap_local else r["s"]), "cap_dl": f(r["dl"]), "cap_ul": f(r["ul"])} for r in rows]
    src = next((d for d in v["devices"] if d["id"] == ln["source"]), None)
    return {**ln, "hours": hours, "bucket": bucket, "points": pts, "seen_at": src and src["seen_at"],
            "others": [{"key": x["key"], "essid": x["essid"], "ap": x["ap"]["name"], "sta": x["sta"]["name"],
                        "ap_where": x["ap"].get("where"), "sta_where": x["sta"].get("where"),
                        "distance": x["distance"], "signal": x["sta"]["signal"], "cap": x["cap_dl"],
                        "bad": any(f["severity"] != "info" for f in x["findings"])} for x in v["links"]]}


def placements(tx: Tx, site_id: Any) -> dict:
    """Where foreign devices belong in the map: links and SNMP devices with the MikroTik port they hang on.
    → {"links": [{key, label, sub, where, macs, names, ips, signal, cap, bad}], "devs": [{id, label, sub, where, macs, …}]}.
    Without a known port (the MAC is not seen on any port) it does not get into the map."""
    v = site_view(tx, site_id)
    links, devs = [], []
    rows = {str(r["id"]): r for r in tx.fetchall("SELECT id, kind, data FROM ext_device WHERE site_id = %(s)s", {"s": str(site_id)})}
    owner = _managed_macs(tx, site_id) if rows else {}     # MAC of the interfaces of the site's managed devices → device

    def seen(data: dict) -> dict:
        """Where the device sees managed devices: the topology memory, for older records without it directly the MAC address table."""
        keep = data.get("fdb_keep")
        if isinstance(keep, dict):
            return {m: v.get("p") for m, v in keep.items() if isinstance(v, dict)}
        fdb = data.get("fdb") or {}
        if data.get("mode") == "snmp":
            return {m: str(port) for port, ms in fdb.items() for m in ms}
        return dict(fdb)

    def sides(ext_id: Any) -> dict | None:
        """Managed devices on the cable and the wireless side of the radio (mostly from its MAC address table)."""
        fdb = seen((rows.get(str(ext_id)) or {}).get("data") or {})
        if not fdb:
            return None
        tally: dict[str, list[int]] = {}
        for m, cnt in fdb.items():
            if m in owner and isinstance(cnt, list) and len(cnt) == 2:
                t = tally.setdefault(owner[m], [0, 0])
                t[0] += int(cnt[0])
                t[1] += int(cnt[1])
        return {"wire": sorted(d for d, (w, a) in tally.items() if w > a), "air": sorted(d for d, (w, a) in tally.items() if a > w)}

    # point-to-multipoint: links with the same transmitter = one node (the transmitter) and its clients under it
    from . import ptmp

    rl = ptmp.roles(tx, site_id)
    by_ap: dict[str, list[dict]] = {}
    for x in v["links"]:
        by_ap.setdefault(x["ap"]["mac"] or x["key"], []).append(x)
    single = []
    for apm, grp in by_ap.items():
        ap = grp[0]["ap"]
        ref = f"ext:{ap['ext_id']}" if ap.get("ext_id") else None
        role = (rl.get(ref) or {}).get("role", "auto") if ref else "auto"
        if role == "ptp" or (len(grp) < 2 and role != "ptmp_ap"):
            single += grp
            continue
        w = ap.get("where") or next((x["sta"].get("where") for x in grp if x["sta"].get("where")), None)
        ap_side = sides(ap.get("ext_id"))
        stations = []
        for x in grp:
            s = x["sta"]
            stations.append({"mac": s["mac"], "label": s["name"] or s["mac"], "sub": s.get("model") or "",
                             "signal": s["signal"], "cap": x["cap_dl"], "side": sides(s.get("ext_id")),
                             "bad": any(f["severity"] != "info" for f in x["findings"])})
        sd = [ap_side] if ap_side else [s["side"] for s in stations if s["side"]]
        if not w and not sd:
            continue
        links.append({"key": f"ptmp-{apm}", "label": (grp[0]["essid"] or ap["name"] or "?") + " · PtMP",
                      "sub": f"{ap['name'] or '?'} · {len(grp)} klientů", "where": w, "sides": sd, "ptmp": True,
                      "union": not ap_side, "stations": stations,
                      "macs": [m for m in [ap["mac"]] + [s["mac"] for s in stations] if m],
                      "names": [n for n in [ap["name"]] + [x["sta"]["name"] for x in grp] if n],
                      "ips": [i for i in [ap["ip"]] + [x["sta"]["ip"] for x in grp] if i],
                      "signal": None, "cap": None, "distance": None,
                      "bad": any(s["bad"] for s in stations)})
    for x in single:
        w = x["ap"].get("where") or x["sta"].get("where")
        sd = [s for s in (sides(x["ap"].get("ext_id")), sides(x["sta"].get("ext_id"))) if s]
        if not w and not sd:
            continue
        links.append({"key": x["key"], "label": x["essid"] or "?", "sub": f"{x['ap']['name'] or '?'} ↔ {x['sta']['name'] or '?'}",
                      "where": w, "sides": sd, "macs": [m for m in (x["ap"]["mac"], x["sta"]["mac"]) if m],
                      "names": [n for n in (x["ap"]["name"], x["sta"]["name"]) if n],
                      "ips": [i for i in (x["ap"]["ip"], x["sta"]["ip"]) if i],
                      "signal": x["sta"]["signal"], "cap": x["cap_dl"], "distance": x["distance"],
                      "bad": any(f["severity"] != "info" for f in x["findings"])})
    for d in v["devices"]:
        if d["kind"] != "snmp":
            continue
        data = (rows.get(d["id"]) or {}).get("data") or {}
        macs = data.get("macs") or []
        # managed devices behind individual ports of a foreign switch (from its MAC address table)
        names = {str(i.get("index")): i.get("name") for i in data.get("ifs") or []}
        behind: dict[str, list[str]] = {}
        for m, port in sorted(seen(data).items()):
            if m in owner and isinstance(port, str):
                ids = behind.setdefault(str(names.get(port) or port), [])
                if owner[m] not in ids:
                    ids.append(owner[m])
        behind = {k: sorted(v) for k, v in behind.items()}
        if not d["where"] and not behind:
            continue
        devs.append({"id": d["id"], "label": d["name"], "sub": d["model"] or "SNMP", "where": d["where"], "macs": macs,
                     "behind": behind,
                     "names": [d["name"]], "ips": [d["ip"]], "ports": d["ports"], "ports_up": d["ports_up"],
                     "bad": d["state"] == "error" or any(x["state"] == "warn" for x in d["values"])})
    return {"links": links, "devs": devs}


def alerts(tx: Tx) -> list[dict]:
    """Findings of all sites as alerts: [{tenant_id, device_id, kind, subject, severity, message}].
    `device_id` is the MikroTik on whose port the foreign device hangs, otherwise the site gateway (or another managed device)."""
    out: list[dict] = []
    rows = tx.fetchall(_ROWS_SQL + " ORDER BY e.site_id, e.name, e.address")
    sites: dict[str, list[dict]] = {}
    for r in rows:
        sites.setdefault(str(r["site_id"]), []).append(r)
    for sid, rs in sites.items():
        fallback = tx.fetchone(
            """SELECT id FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline')
               ORDER BY (role::text = 'gateway') DESC, adopted_at NULLS LAST LIMIT 1""", {"s": sid})
        anchors: dict[str, str | None] = {}
        for r in rs:
            w = _where(tx, sid, (r.get("data") or {}).get("macs") or [])
            anchors[str(r["id"])] = w["device_id"] if w else (str(fallback["id"]) if fallback else None)
        for f in build(rs)["findings"]:
            dev = anchors.get(f["ext_id"])
            if dev:
                out.append({"tenant_id": rs[0]["tenant_id"], "device_id": dev, "kind": f"ext_{f['code']}",
                            "subject": f["subject"], "severity": f["severity"], "message": f["message"]})
    return out
