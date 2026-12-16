"""WinBox through the controller: temporary access to a device on request that expires by itself.

Session flow:
1. A technician or admin clicks "Open WinBox" and writes a reason (audit `winbox.open`).
2. The controller creates a temporary user `mtc-wbx-<name>-<random>` on the device:
   - group `full` for admins, `read` for technicians (can be turned off);
   - login is allowed only from the controller's address (`address=`), WinBox on the device is allowed only for the
     controller anyway;
   - the random password is stored only until the session ends, sealed (`SecretBox`, context bound to the session).
3. A safeguard is created on the device: a scheduler that logs out and deletes the user by itself after the longest
   possible session length, even if the controller goes down.
4. The `mtc-winbox` service (`wbrelay.py`) opens a TCP port from the range on the controller. The port accepts
   connections only from the public address that requested the session and forwards them through the tunnel to port
   8291 of the device. WinBox is encrypted from the client all the way to the device, the controller sees only an
   encrypted stream.
5. The session ends:
   - after expiry (default 30 min, can be extended to at most 4 h);
   - after inactivity (10 min without an open connection);
   - with the "End" button.
   Then the relay closes the port and the connections and the worker (`reap`) deletes the user and the safeguard on the
   device, requests a backup and an inventory (changes from the session show in the configuration history) and writes
   the audit `winbox.closed`.

The setting (Settings → Remote access, key `winbox` in `system_setting`, operator only) is off by default.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import re
import secrets
import string
from typing import Any

from . import routeros
from .db import Database, Tx, operator_scope, tenant_scope
from .security import SealedSecret, SecretBox
from .services import NotFound, ServiceError, audit, device_api

log = logging.getLogger("mtcontroller.winbox")
KEY = "winbox"
WINBOX_PORT = 8291
OPEN = ("open", "closing")
_MON = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]


def defaults() -> dict:
    return {"enabled": False, "port_from": 40000, "port_to": 40049, "session_min": 30, "max_hours": 4,
            "idle_min": 10, "require_reason": True, "tech_read_only": True}


def validate(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ServiceError("neplatné nastavení")
    out = defaults()

    def num(k: str, lo: int, hi: int) -> int:
        try:
            v = int(data.get(k, out[k]))
        except (TypeError, ValueError):
            raise ServiceError(f"neplatná hodnota {k}") from None
        if not lo <= v <= hi:
            raise ServiceError(f"{k} musí být {lo}–{hi}")
        return v

    for k in ("enabled", "require_reason", "tech_read_only"):
        if k in data:
            out[k] = bool(data[k])
    out["port_from"] = num("port_from", 1024, 65000)
    out["port_to"] = num("port_to", 1024, 65000)
    if not out["port_from"] <= out["port_to"] <= out["port_from"] + 999:
        raise ServiceError("rozsah portů: od ≤ do, nejvýš 1000 portů")
    out["session_min"] = num("session_min", 5, 240)
    out["max_hours"] = num("max_hours", 1, 24)
    out["idle_min"] = num("idle_min", 2, 120)
    if out["session_min"] > out["max_hours"] * 60:
        raise ServiceError("délka relace nesmí být delší než nejdelší povolená")
    return out


def load_settings(db: Database) -> dict:
    with operator_scope(db) as tx:
        r = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
    try:
        return validate(r["data"] if r else {})
    except ServiceError:
        return defaults()


def save_settings(db: Database, data: dict, user_id: Any = None, ip: str | None = None) -> dict:
    new = validate(data)
    with operator_scope(db) as tx:
        before = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
        tx.execute("""INSERT INTO system_setting (key, data) VALUES (%(k)s, %(d)s)
                      ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()""",
                   {"k": KEY, "d": new})
        audit(tx, "system.winbox", user_id=user_id, target="system:winbox",
              before=before["data"] if before else None, after=new, ip=ip)
    return new


# --- helpers --------------------------------------------------------------------


def _ctx(session_id: Any) -> bytes:
    return f"winbox:{session_id}:password".encode()


def _password() -> str:
    abc = string.ascii_letters + string.digits
    return "".join(secrets.choice(abc) for _ in range(20))


def _username(email: str) -> str:
    slug = re.sub(r"[^a-z0-9]", "", (email or "").split("@")[0].lower())[:12] or "user"
    return f"mtc-wbx-{slug}-{secrets.token_hex(2)}"


def _ip(v: str | None) -> str:
    try:
        return str(ipaddress.ip_address(str(v or "").strip()))
    except ValueError:
        raise ServiceError("nejde zjistit adresu, odkud se připojuješ") from None


def device_clock_plus(clock: dict, delta: dt.timedelta) -> tuple[str, str]:
    """Device time + delta as (start-date, start-time) for the scheduler, in the format the device itself uses
    (RouterOS 7.10+ ISO `2026-12-05`, older `dec/05/2026`)."""
    d, t = str(clock.get("date") or ""), str(clock.get("time") or "")
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", d)
    old = re.fullmatch(r"([a-z]{3})/(\d{2})/(\d{4})", d.lower())
    if not re.fullmatch(r"\d{2}:\d{2}:\d{2}", t) or not (m or old):
        raise ServiceError(f"neznámý formát času zařízení: {d} {t}")
    base = (dt.datetime(int(m[1]), int(m[2]), int(m[3])) if m
            else dt.datetime(int(old[3]), _MON.index(old[1]) + 1, int(old[2])))
    h, mi, s = (int(x) for x in t.split(":"))
    end = base.replace(hour=h, minute=mi, second=s) + delta
    date = end.strftime("%Y-%m-%d") if m else f"{_MON[end.month - 1]}/{end.day:02d}/{end.year}"
    return date, end.strftime("%H:%M:%S")


def _dev(tx: Tx, did: Any) -> dict:
    d = tx.fetchone("""SELECT id, tenant_id, site_id, identity, serial, state, host(tunnel_ip) AS tunnel_ip,
                              api_cert_fingerprint AS fp
                       FROM device WHERE id = %(d)s""", {"d": str(did)})
    if not d:
        raise NotFound("zařízení neexistuje")
    return d


def _find_id(api, path: str, name: str) -> str | None:
    rows = api.get(path, name=name) or []
    rows = rows if isinstance(rows, list) else [rows]
    return next((str(r.get(".id")) for r in rows if r.get("name") == name and r.get(".id")), None)


def _remove_on_device(api, user: str) -> None:
    """User and safeguard gone (what is already gone does not matter)."""
    for path in ("/system/scheduler", "/user"):
        rid = _find_id(api, path, user)
        if rid:
            api.delete(f"{path}/{rid}")


_COLS = """s.id, s.tenant_id, s.site_id, s.device_id, s.user_id, s.username, s.grp, s.port, host(s.allow_ip) AS allow_ip,
           s.connect_host, s.reason, s.status, s.created_at, s.expires_at, s.max_until, s.last_active, s.closed_at,
           s.close_reason, d.identity AS device, u.email AS user_email"""
_FROM = """FROM winbox_session s JOIN device d ON d.id = s.device_id LEFT JOIN app_user u ON u.id = s.user_id"""


def view(r: dict, password: str | None = None) -> dict:
    out = {k: (v.isoformat() if isinstance(v, dt.datetime) else str(v) if k.endswith("id") and v is not None else v)
           for k, v in r.items()}
    out["connect"] = f"{r['connect_host']}:{r['port']}"
    if password is not None:
        out["password"] = password
    return out


# --- relace ----------------------------------------------------------------------


def open_session(db: Database, box: SecretBox, settings, tenant_id: Any, device_id: Any, *, user_id: Any, email: str,
                 manage: bool, allow_ip: str | None, connect_host: str, reason: str | None) -> dict:
    """Creates a session (or returns the running session of the same user on the same device)."""
    cfg = load_settings(db)
    if not cfg["enabled"]:
        raise ServiceError("WinBox přes controller je vypnutý (Nastavení → Vzdálený přístup)")
    reason = (reason or "").strip()[:200]
    if cfg["require_reason"] and len(reason) < 3:
        raise ServiceError("napiš důvod relace – zapíše se do auditu")
    ip = _ip(allow_ip)
    host = re.sub(r"[^A-Za-z0-9.:\[\]-]", "", str(connect_host or ""))[:200] or "controller"
    grp = "full" if manage or not cfg["tech_read_only"] else "read"
    with tenant_scope(db, tenant_id) as tx:
        d = _dev(tx, device_id)
        if d["state"] != "adopted":
            raise ServiceError(f"{d['identity'] or d['serial']} není online")
        cur = tx.fetchone(f"SELECT {_COLS}, s.wrapped_key, s.ciphertext, s.key_version {_FROM} "
                          "WHERE s.device_id = %(d)s AND s.user_id = %(u)s AND s.status = 'open'",
                          {"d": str(device_id), "u": str(user_id)})
        if cur:
            pw = box.open(SealedSecret(bytes(cur["wrapped_key"]), bytes(cur["ciphertext"]), cur["key_version"]),
                          _ctx(cur["id"])).decode()
            return view({k: v for k, v in cur.items() if k not in ("wrapped_key", "ciphertext", "key_version")}, pw)
    # free port: occupancy across customers is known only to the operator (only port numbers, no customer data)
    with operator_scope(db) as tx:
        used = {r["port"] for r in tx.fetchall("SELECT port FROM winbox_session WHERE status IN ('open', 'closing')")}
    free = [p for p in range(cfg["port_from"], cfg["port_to"] + 1) if p not in used]
    if not free:
        raise ServiceError("všechny porty pro WinBox jsou obsazené – ukonči jinou relaci nebo rozšiř rozsah")
    user, pw = _username(email), _password()
    now = dt.datetime.now(dt.timezone.utc)
    max_until = now + dt.timedelta(hours=cfg["max_hours"])
    expires = min(max_until, now + dt.timedelta(minutes=cfg["session_min"]))
    with tenant_scope(db, tenant_id) as tx:
        api = device_api(tx, box, d, timeout=10.0)
    try:
        clock = api.get("/system/clock") or {}
        date, time = device_clock_plus(clock if isinstance(clock, dict) else {}, dt.timedelta(hours=cfg["max_hours"], minutes=5))
        api.put("/user", {"name": user, "group": grp, "password": pw,
                          "address": f"{settings.tunnel.controller_ip}/32", "comment": "mtc winbox - docasny pristup"})
        try:
            api.put("/system/scheduler", {"name": user, "start-date": date, "start-time": time, "interval": "0s",
                                          "on-event": routeros.winbox_cleanup(user),
                                          "comment": "mtc winbox - pojistka smaze docasneho uzivatele"})
        except Exception:
            _remove_on_device(api, user)                # do not leave the user without a safeguard
            raise
    except ServiceError:
        raise
    except Exception as e:  # noqa: BLE001 – pass the device error to the user
        raise ServiceError(f"WinBox na {d['identity'] or d['serial']} nejde připravit: {str(e)[:200]}") from e
    finally:
        close = getattr(api, "close", None)
        if close:
            close()
    sid = None
    for port in free[:5]:                               # a concurrent request may take the port first
        try:
            with tenant_scope(db, tenant_id) as tx:
                r = tx.fetchone(
                    """INSERT INTO winbox_session (tenant_id, site_id, device_id, user_id, username, grp, port, allow_ip,
                                                   connect_host, reason, expires_at, max_until)
                       VALUES (%(t)s, %(s)s, %(d)s, %(u)s, %(n)s, %(g)s, %(p)s, %(ip)s, %(h)s, %(r)s, %(e)s, %(m)s)
                       RETURNING id""",
                    {"t": str(tenant_id), "s": str(d["site_id"]) if d["site_id"] else None, "d": str(device_id),
                     "u": str(user_id), "n": user, "g": grp, "p": port, "ip": ip, "h": host, "r": reason or None,
                     "e": expires, "m": max_until})
                sid = r["id"]
                sealed = box.seal(pw.encode(), _ctx(sid))
                tx.execute("""UPDATE winbox_session SET wrapped_key = %(w)s, ciphertext = %(c)s, key_version = %(v)s
                              WHERE id = %(id)s""",
                           {"w": sealed.wrapped_key, "c": sealed.ciphertext, "v": sealed.key_version, "id": sid})
                audit(tx, "winbox.open", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
                      after={"session": str(sid), "username": user, "group": grp, "port": port, "allow_ip": ip,
                             "reason": reason or None, "expires_at": expires.isoformat()}, ip=ip)
                row = tx.fetchone(f"SELECT {_COLS} {_FROM} WHERE s.id = %(id)s", {"id": sid})
            return view(row, pw)
        except Exception as e:  # noqa: BLE001 – port collision → next
            if "winbox_session_port" not in str(e):
                break
    # the session cannot be stored: delete the user on the device right away
    with tenant_scope(db, tenant_id) as tx:
        api = device_api(tx, box, d, timeout=10.0)
    try:
        _remove_on_device(api, user)
    finally:
        close = getattr(api, "close", None)
        if close:
            close()
    raise ServiceError("relaci se nepodařilo uložit – zkus to znovu")


def get_session(db: Database, box: SecretBox, tenant_id: Any, sid: Any, user_id: Any) -> dict:
    """Session with the password – only for whoever created it, and only while it runs."""
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone(f"SELECT {_COLS}, s.wrapped_key, s.ciphertext, s.key_version {_FROM} WHERE s.id = %(id)s",
                        {"id": str(sid)})
    if not r:
        raise NotFound("relace neexistuje")
    pw = None
    if r["status"] == "open" and str(r["user_id"]) == str(user_id) and r["wrapped_key"]:
        pw = box.open(SealedSecret(bytes(r["wrapped_key"]), bytes(r["ciphertext"]), r["key_version"]), _ctx(r["id"])).decode()
    return view({k: v for k, v in r.items() if k not in ("wrapped_key", "ciphertext", "key_version")}, pw)


def list_sessions(db: Database, tenant_id: Any | None, device_id: Any = None, limit: int = 50) -> dict:
    """Running sessions and the last `limit` ended ones (for a customer, a device, or all for the operator)."""
    where, args = [], {"l": limit}
    if device_id:
        where.append("s.device_id = %(d)s")
        args["d"] = str(device_id)
    w = (" AND " + " AND ".join(where)) if where else ""

    def q(tx: Tx) -> dict:
        live = tx.fetchall(f"SELECT {_COLS} {_FROM} WHERE s.status IN ('open', 'closing'){w} ORDER BY s.created_at", args)
        past = tx.fetchall(f"SELECT {_COLS} {_FROM} WHERE s.status = 'closed'{w} ORDER BY s.created_at DESC LIMIT %(l)s", args)
        return {"live": [view(r) for r in live], "past": [view(r) for r in past]}

    if tenant_id is None:
        with operator_scope(db) as tx:
            return q(tx)
    with tenant_scope(db, tenant_id) as tx:
        return q(tx)


def extend(db: Database, tenant_id: Any, sid: Any, user_id: Any, manage: bool, ip: str | None = None) -> dict:
    cfg = load_settings(db)
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("SELECT id, user_id, device_id, expires_at, max_until, status FROM winbox_session WHERE id = %(id)s FOR UPDATE",
                        {"id": str(sid)})
        if not r or r["status"] != "open":
            raise NotFound("relace neběží")
        if str(r["user_id"]) != str(user_id) and not manage:
            raise ServiceError("prodloužit může jen ten, kdo relaci otevřel, nebo správce")
        now = dt.datetime.now(dt.timezone.utc)
        new = min(r["max_until"], max(r["expires_at"], now) + dt.timedelta(minutes=cfg["session_min"]))
        if new <= r["expires_at"]:
            raise ServiceError("relace už má nejdelší povolenou délku")
        tx.execute("UPDATE winbox_session SET expires_at = %(e)s WHERE id = %(id)s", {"e": new, "id": str(sid)})
        audit(tx, "winbox.extend", tenant_id=tenant_id, user_id=user_id, target=f"device:{r['device_id']}",
              before={"expires_at": r["expires_at"].isoformat()}, after={"session": str(sid), "expires_at": new.isoformat()}, ip=ip)
    return {"ok": True, "expires_at": new.isoformat()}


def close(db: Database, box: SecretBox, tenant_id: Any, sid: Any, reason: str, user_id: Any = None,
          ip: str | None = None) -> bool:
    """Ends a session: the relay closes the port (state), the user and the safeguard are deleted from the device, a backup is requested."""
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("""UPDATE winbox_session SET status = 'closing', close_reason = coalesce(close_reason, %(r)s),
                                  wrapped_key = NULL, ciphertext = NULL, key_version = NULL
                           WHERE id = %(id)s AND status = 'open' RETURNING id, device_id, username""",
                        {"id": str(sid), "r": reason})
        if user_id is not None and r:
            audit(tx, "winbox.close", tenant_id=tenant_id, user_id=user_id, target=f"device:{r['device_id']}",
                  after={"session": str(sid), "reason": reason}, ip=ip)
    if not r:
        return False
    finish(db, box, tenant_id, sid)
    return True


def finish(db: Database, box: SecretBox, tenant_id: Any, sid: Any) -> bool:
    """Sessions in the closing state: delete the user on the device. An unreachable device = try next time
    (the safeguard on the device deletes it anyway)."""
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("SELECT id, device_id, username, close_reason, created_at FROM winbox_session WHERE id = %(id)s AND status = 'closing'",
                        {"id": str(sid)})
        if not r:
            return False
        d = _dev(tx, r["device_id"])
        try:
            api = device_api(tx, box, d, timeout=8.0)
        except ServiceError:
            api = None
    removed = False
    if api is not None:
        try:
            _remove_on_device(api, r["username"])
            removed = True
        except Exception as e:  # noqa: BLE001
            log.info("winbox %s: uživatele %s zatím nejde smazat: %s", sid, r["username"], e)
        finally:
            close_ = getattr(api, "close", None)
            if close_:
                close_()
    with tenant_scope(db, tenant_id) as tx:
        if not removed:
            # device unreachable: give up after half an hour – the safeguard on the device deletes the user
            if r["created_at"] > dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24) and \
                    not tx.fetchone("SELECT 1 FROM winbox_session WHERE id = %(id)s AND closed_at IS NULL "
                                    "AND expires_at < now() - interval '30 minutes'", {"id": str(sid)}):
                return False
        tx.execute("UPDATE winbox_session SET status = 'closed', closed_at = now() WHERE id = %(id)s", {"id": str(sid)})
        # changes from the session: backup and inventory right away → configuration history
        tx.execute("UPDATE device SET backup_at = NULL, backup_retry_at = NULL, inventory_at = NULL WHERE id = %(d)s AND state = 'adopted'",
                   {"d": str(r["device_id"])})
        audit(tx, "winbox.closed", tenant_id=tenant_id, target=f"device:{r['device_id']}",
              after={"session": str(sid), "username": r["username"], "reason": r["close_reason"],
                     "user_removed": removed})
    return True


def reap(db: Database, box: SecretBox) -> int:
    """Worker step: end expired and idle sessions, finish the ones in progress. Returns the number ended."""
    cfg = load_settings(db)
    with operator_scope(db) as tx:
        due = tx.fetchall(
            """UPDATE winbox_session SET status = 'closing', wrapped_key = NULL, ciphertext = NULL, key_version = NULL,
                      close_reason = CASE WHEN expires_at <= now() THEN 'expired' ELSE 'idle' END
               WHERE status = 'open' AND (expires_at <= now()
                     OR coalesce(last_active, created_at) < now() - make_interval(mins => %(i)s))
               RETURNING id, tenant_id""", {"i": cfg["idle_min"]})
        # feature turned off: running sessions end
        if not cfg["enabled"]:
            due += tx.fetchall("""UPDATE winbox_session SET status = 'closing', close_reason = 'disabled',
                                         wrapped_key = NULL, ciphertext = NULL, key_version = NULL
                                  WHERE status = 'open' RETURNING id, tenant_id""")
        pending = tx.fetchall("SELECT id, tenant_id FROM winbox_session WHERE status = 'closing'")
    n = 0
    for r in pending:
        try:
            if finish(db, box, r["tenant_id"], r["id"]):
                n += 1
        except Exception:  # noqa: BLE001 – one session must not stop the others
            log.exception("winbox %s: ukončení selhalo", r["id"])
    return n
