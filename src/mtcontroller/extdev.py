"""Cizí zařízení: zařízení jiných výrobců, kterých se controller jen ptá na stav.

Zatím druh `airos` – Ubiquiti airOS 8 přes jeho webové rozhraní (přihlášení na /api/auth, stav ze /status.cgi).
Z jednoho dotazu jsou vidět oba konce bezdrátového spoje, takže stačí přidat jeden z nich; protistrana se
v seznamu ukáže sama („přes …“).

Zásady:
- jen čtení: controller v cizím zařízení nic nenastavuje, nerestartuje ani neaktualizuje,
- certifikát zařízení je vlastní (nepodepsaný), proto se při přidání připne jeho otisk; přihlašovací údaje
  se pošlou jen spojením, jehož certifikát má přesně tenhle otisk (stejný postup jako u RouterOS REST),
- heslo je v DB jen zabalené SecretBoxem s kontextem vázaným na záznam a nikam se neloguje,
- controller se ptá přímo ze své sítě (místní režim nebo směrovaná síť zákazníka); adresa musí být IP.

Upozornění se ukládají jako běžné alerty k MikroTiku, na jehož portu cizí zařízení visí (podle MAC adresy),
jinak k bráně lokality – tabulka `alert` je vázaná na spravované zařízení.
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

from .db import Database, Tx, operator_scope, tenant_scope
from .rosapi import PinMismatch, _PinnedConnection, normalize_fp
from .security import SealedSecret, SecretBox
from .services import NotFound, ServiceError, audit

log = logging.getLogger("mtcontroller.extdev")

KINDS = ("airos",)
POLL_EVERY_S = 60
SAMPLE_EVERY_MIN = 5
SAMPLE_DAYS = 45
TIMEOUT = 8.0
MAX_BODY = 2 * 1024 * 1024
FAILS_DOWN = 3          # tolikrát po sobě bez odpovědi, než se ohlásí výpadek
LINK_LOST_MIN = 2       # jak dlouho smí spoj být bez protistrany (restart, aktualizace)
SIGNAL_GAP_DB = 6       # signál horší než očekávaný o tolik dB
MEM_LOW_PCT = 15        # volná paměť pod tolik procent
_FP = re.compile(r"^[0-9a-f]{64}$")
_KEY = re.compile(r"^[0-9A-F]{12}-[0-9A-F]{12}$")


class ExtError(ServiceError):
    pass


class AuthFailed(ExtError):
    pass


# --- adresa a TLS ---------------------------------------------------------------------------------------------


def parse_address(v: Any) -> tuple[str, int]:
    """'192.168.1.20', '192.168.1.20:8443' nebo '[fd00::1]:443' → (host, port). Jen IP adresy sítě zákazníka."""
    s = str(v or "").strip()
    host, port = s, 443
    m = re.match(r"^\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?$", s) or re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$", s)
    if m:
        host, port = m.group(1), int(m.group(2) or 443)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ServiceError("adresa musí být IP adresa zařízení (volitelně s portem, např. 192.168.1.20:8443)") from None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ServiceError("tahle adresa nepatří zařízení v síti")
    if not 1 <= port <= 65535:
        raise ServiceError("port musí být 1–65535")
    return str(ip), port


def format_address(host: str, port: int) -> str:
    if port == 443:
        return host
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def fetch_fingerprint(host: str, port: int, timeout: float = TIMEOUT) -> str:
    """SHA-256 otisk certifikátu, který zařízení nabízí. Jen navázání TLS – nic se neposílá, tím spíš ne heslo.
    Řetěz se neověřuje (certifikát je vlastní); otisk potvrdí člověk a dál se vyžaduje přesná shoda."""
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

_sessions: dict[str, dict] = {}      # {klíč: {cookie, csrf}} – ať se controller nepřihlašuje každou minutu znovu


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
    """Přihlásí se a vrátí /status.cgi jako slovník. `connect` je pro testy (vrací hotové spojení)."""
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
            sess = None                    # relace z minula vypršela – přihlásit znovu
        try:
            st = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            raise ExtError("airOS nevrátil stav ve čitelné podobě (vypršelé přihlášení?)") from None
        if not isinstance(st, dict) or not isinstance(st.get("host"), dict):
            raise ExtError("odpověď nevypadá jako stav airOS")
        if cache_key:
            _sessions[cache_key] = sess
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
    """Stav airOS (/status.cgi) → naše podoba. Signály v dBm, kapacity v kb/s, časy v sekundách.

    `signal` je vždy to, co slyší dané zařízení; `signal_expect` hodnota, kterou airOS na tu vzdálenost a výkon
    čeká. airOS očekávání udává po směrech (dl = AP → stanice, ul = stanice → AP), proto se podle role otáčí."""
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
    return {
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


# --- uložení a správa -----------------------------------------------------------------------------------------


def _ctx(ext_id: Any) -> bytes:
    return f"ext:{ext_id}:password".encode()


def _password(box: SecretBox, row: dict) -> str:
    sealed = SealedSecret(bytes(row["wrapped_key"]), bytes(row["ciphertext"]), row["key_version"])
    return box.open(sealed, _ctx(row["id"])).decode()


def _creds(kind: Any, username: Any, password: Any) -> tuple[str, str]:
    if kind not in KINDS:
        raise ServiceError("neznámý druh cizího zařízení")
    user, pw = str(username or "").strip(), str(password or "")
    if not user or len(user) > 100 or not pw or len(pw) > 200:
        raise ServiceError("vyplň uživatele a heslo")
    return user, pw


def probe(kind: Any, address: Any, username: Any, password: Any, fingerprint: Any = None) -> dict:
    """Zkouška před přidáním. Bez otisku jen přečte certifikát a vrátí jeho otisk k potvrzení (heslo se neposílá);
    s potvrzeným otiskem se přihlásí a vrátí, co na adrese je."""
    user, pw = _creds(kind, username, password)
    host, port = parse_address(address)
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
        password: Any, fingerprint: Any, *, user_id: Any = None, ip: str | None = None) -> dict:
    """Přidá cizí zařízení. Otisk musí být potvrzený (probe) a zařízení musí právě teď odpovědět."""
    user, pw = _creds(kind, username, password)
    host, port = parse_address(address)
    fp = normalize_fp(str(fingerprint or ""))
    if not _FP.match(fp):
        raise ServiceError("chybí potvrzený otisk certifikátu")
    addr = format_address(host, port)
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        if tx.fetchone("SELECT 1 FROM ext_device WHERE site_id = %(s)s AND address = %(a)s", {"s": str(site_id), "a": addr}):
            raise ServiceError("tahle adresa už v lokalitě je")
    d = normalize(airos_status(host, port, user, pw, fp))
    eid = str(uuid.uuid4())
    sealed = box.seal(pw.encode(), _ctx(eid))
    with tenant_scope(db, tenant_id) as tx:
        tx.execute(
            """INSERT INTO ext_device (id, tenant_id, site_id, kind, address, username, wrapped_key, ciphertext, key_version,
                                       cert_fp, name, state, data, polled_at, seen_at, created_by)
               VALUES (%(i)s, %(t)s, %(s)s, %(k)s, %(a)s, %(u)s, %(w)s, %(c)s, %(v)s, %(fp)s, %(n)s, 'ok', %(d)s, now(), now(), %(by)s)""",
            {"i": eid, "t": str(tenant_id), "s": str(site_id), "k": kind, "a": addr, "u": user, "w": sealed.wrapped_key,
             "c": sealed.ciphertext, "v": sealed.key_version, "fp": fp, "n": d["name"] or addr, "d": d,
             "by": str(user_id) if user_id else None})
        audit(tx, "extdev.add", tenant_id=tenant_id, user_id=user_id, target=f"ext:{eid}",
              after={"kind": kind, "address": addr, "name": d["name"], "username": user}, ip=ip)
    return {"id": eid, "summary": _summary(d)}


def update(db: Database, box: SecretBox, tenant_id: Any, ext_id: Any, *, username: Any = None, password: Any = None,
           fingerprint: Any = None, user_id: Any = None, ip: str | None = None) -> dict:
    """Změna přístupu: nové jméno/heslo a/nebo přijetí nového certifikátu. Bez `fingerprint` vrátí otisk, který
    zařízení nabízí teď, k potvrzení; uloží se až s ním a po úspěšném přihlášení."""
    with tenant_scope(db, tenant_id) as tx:
        row = tx.fetchone("""SELECT id, kind, address, username, wrapped_key, ciphertext, key_version, cert_fp
                             FROM ext_device WHERE id = %(i)s""", {"i": str(ext_id)})
    if not row:
        raise NotFound("cizí zařízení neexistuje")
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


# --- pravidelné dotazy ----------------------------------------------------------------------------------------

_last_retention = float("-inf")


def _store(tx: Tx, row: dict, d: dict | None, err: str | None) -> None:
    if d is None:
        tx.execute("""UPDATE ext_device SET state = 'error', error = %(e)s, fails = fails + 1, polled_at = now()
                      WHERE id = %(i)s""", {"e": (err or "")[:300], "i": str(row["id"])})
        return
    lost = bool(d["ptp"] and not d["links"])
    tx.execute(
        """UPDATE ext_device SET state = 'ok', error = NULL, fails = 0, data = %(d)s, name = %(n)s, polled_at = now(),
                  seen_at = now(), link_lost = CASE WHEN %(lost)s THEN coalesce(link_lost, now()) ELSE NULL END
           WHERE id = %(i)s""", {"d": d, "n": d["name"] or row["address"], "lost": lost, "i": str(row["id"])})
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
    """Krok workeru: zeptá se zařízení, která jsou na řadě. `fetch(row, password)` je pro testy."""
    from concurrent.futures import ThreadPoolExecutor

    global _last_retention
    with operator_scope(db) as tx:
        rows = tx.fetchall(
            """SELECT id, tenant_id, kind, address, username, wrapped_key, ciphertext, key_version, cert_fp, data
               FROM ext_device
               WHERE %(force)s OR polled_at IS NULL OR polled_at < now() - make_interval(secs => %(s)s)
               ORDER BY polled_at NULLS FIRST LIMIT %(n)s""", {"s": POLL_EVERY_S - 5, "n": limit, "force": force})
        if time.monotonic() - _last_retention > 3600:
            _last_retention = time.monotonic()
            tx.execute("DELETE FROM ext_sample WHERE at < now() - make_interval(days => %(d)s)", {"d": SAMPLE_DAYS})
    if not rows:
        return 0

    def one(row: dict) -> bool:
        d, err = None, None
        try:
            pw = _password(box, row)
            if fetch:
                st = fetch(row, pw)
            else:
                host, port = parse_address(row["address"])
                st = airos_status(host, port, row["username"], pw, row["cert_fp"], cache_key=str(row["id"]))
            d = normalize(st)
        except ServiceError as e:
            err = str(e)
        except Exception as e:                      # rozbitá odpověď nesmí shodit celý krok; bez podrobností do DB
            log.info("cizí zařízení %s: %s", row["id"], type(e).__name__)
            err = "dotaz na zařízení selhal"
        with tenant_scope(db, row["tenant_id"]) as tx:
            _store(tx, row, d, err)
        return d is not None

    with ThreadPoolExecutor(max_workers=8) as pool:
        return sum(pool.map(one, rows))


# --- čtení pro rozhraní a upozornění --------------------------------------------------------------------------


def link_key(ap_mac: str, sta_mac: str) -> str:
    return f"{ap_mac.replace(':', '')}-{sta_mac.replace(':', '')}"


def _gap(sig: Any, exp: Any) -> int | None:
    return None if sig is None or exp is None else int(exp) - int(sig)


def _mem_pct(free: Any, total: Any) -> int | None:
    return round(100 * free / total) if free is not None and total else None


def _where(tx: Tx, site_id: Any, macs: list[str]) -> dict | None:
    """Port MikroTiku, na kterém je zařízení vidět (podle MAC adresy v přehledu klientů lokality)."""
    if not macs:
        return None
    r = tx.fetchone(
        """SELECT c.device_id, c.port, coalesce(nullif(d.identity, ''), d.serial) AS device
           FROM client c JOIN device d ON d.id = c.device_id
           WHERE c.site_id = %(s)s AND c.mac = ANY(string_to_array(%(m)s, ',')) AND c.port IS NOT NULL AND c.ssid IS NULL
           ORDER BY c.last_seen DESC LIMIT 1""", {"s": str(site_id), "m": ",".join(macs)})
    return {"device_id": str(r["device_id"]), "device": r["device"], "port": r["port"]} if r else None


def _end(d: dict, ln: dict, local: bool) -> dict:
    """Jeden konec spoje z pohledu zařízení `d`: jeho vlastní (local), nebo protistrana."""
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
    """Poslední známý stav se používá i přes jeden dva nepovedené dotazy – spoj kvůli nim z přehledu nemizí."""
    return r["state"] == "ok" or (r["state"] == "error" and r["fails"] < FAILS_DOWN)


def build(rows: list[dict]) -> dict:
    """Z uložených stavů zařízení jedné lokality složí spoje a zjištění. Čisté (bez DB).

    rows: [{id, kind, address, name, state, error, fails, data, seen_at, polled_at, link_lost_min, fresh}]
    → {"links": [...], "findings": [...]}; spoj viděný z obou konců se bere od toho, kdo odpovídá."""
    links: dict[str, dict] = {}
    for r in sorted(rows, key=lambda r: (r["state"] != "ok", (r.get("data") or {}).get("mode") != "ap", str(r["id"]))):
        d = r.get("data")
        if not d or not _usable(r):
            continue
        for ln in d["links"]:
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
    for i, a in enumerate(lst):
        for b in lst[i + 1:]:
            if a["freq"] and b["freq"] and abs(a["freq"] - b["freq"]) < ((a["chanbw"] or 20) + (b["chanbw"] or 20)) / 2:
                add("channel", "warning", a["source"], f"{a['essid']} / {b['essid']}",
                    f"spoje {a['essid']} a {b['essid']} vysílají na překrývajících se kanálech "
                    f"({a['freq']} MHz / {a['chanbw']} MHz a {b['freq']} MHz / {b['chanbw']} MHz) a ruší se. "
                    f"Přelaď jeden z nich nebo zuž kanál.", a["key"])
    for ln in lst:
        ln["findings"] = [f for f in out if f["link"] == ln["key"]]
    return {"links": lst, "findings": out}


_ROWS_SQL = """SELECT e.id, e.tenant_id, e.site_id, e.kind, e.address, e.username, e.name, e.state, e.error, e.fails, e.data,
                      e.seen_at, e.polled_at, e.cert_fp, e.created_at,
                      CASE WHEN e.link_lost IS NULL THEN NULL
                           ELSE (extract(epoch FROM now() - e.link_lost) / 60)::int END AS link_lost_min
               FROM ext_device e"""


def site_view(tx: Tx, site_id: Any) -> dict:
    """Seznam cizích zařízení lokality (i protistran, které známe jen z druhého konce), spoje a zjištění."""
    rows = tx.fetchall(_ROWS_SQL + " WHERE e.site_id = %(s)s ORDER BY e.name, e.address", {"s": str(site_id)})
    b = build(rows)
    known = {m for r in rows for m in ((r.get("data") or {}).get("macs") or [])}
    devices = []
    for r in rows:
        d = r.get("data") or {}
        ln = (d.get("links") or [None])[0]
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
    """Karta spoje: stav obou konců, zjištění, ostatní spoje lokality (pro schéma) a průběh signálu."""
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


def alerts(tx: Tx) -> list[dict]:
    """Zjištění všech lokalit jako alerty: [{tenant_id, device_id, kind, subject, severity, message}].
    `device_id` je MikroTik, na jehož portu cizí zařízení visí, jinak brána (nebo jiné spravované zařízení) lokality."""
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
