"""Groups (tags) for devices and clients.

A group is just a label: search, filtering and monitoring. It sets nothing on devices by itself. It belongs either
to the whole customer (`site_id` NULL – offered in all sites) or to one site. A member is a device (id) or a client
(MAC); one member can be in several groups.

`watch`: watch the availability of clients in the group – when a client is silent for `WATCH_AFTER_MIN` minutes,
an alert `group_client_offline` is raised on the device where it was last seen (cameras, readers, machines).
Devices have their own unavailability alert, it is not reported again here.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from .db import Database, Tx, tenant_scope
from .services import NotFound, ServiceError, audit

COLORS = ("blue", "orange", "green", "purple", "red", "gray")
RULES = ("none", "no_internet")   # traffic rule: what is normal for the group's clients (flowwatch); blocks nothing
KINDS = ("device", "client")
MAX_GROUPS = 200
MAX_BATCH = 500
WATCH_AFTER_MIN = 15
WATCH_FORGET_DAYS = 14      # a client silent for longer is no longer reported (a retired unit)
_MAC = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def _name(v: Any) -> str:
    name = " ".join(str(v or "").split())
    if not name or len(name) > 40:
        raise ServiceError("jméno skupiny musí mít 1 až 40 znaků")
    return name


def _ref(kind: Any, ref: Any) -> tuple[str, str]:
    if kind not in KINDS:
        raise ServiceError("člen skupiny je zařízení nebo klient")
    if kind == "client":
        mac = str(ref or "").strip().upper().replace("-", ":")
        if not _MAC.match(mac):
            raise ServiceError("neplatná MAC adresa klienta")
        return kind, mac
    try:
        return kind, str(uuid.UUID(str(ref)))
    except ValueError:
        raise ServiceError("neplatné id zařízení") from None


def listing(tx: Tx) -> list[dict]:
    """All groups of the customer with members: [{id, name, color, site_id, watch, devices: [id], clients: [mac]}]."""
    out = {str(r["id"]): {"id": str(r["id"]), "name": r["name"], "color": r["color"], "watch": bool(r["watch"]), "rule": r["rule"],
                          "site_id": str(r["site_id"]) if r["site_id"] else None, "devices": [], "clients": []}
           for r in tx.fetchall("SELECT id, name, color, site_id, watch, rule FROM grp ORDER BY lower(name)")}
    for m in tx.fetchall("SELECT grp_id, kind, ref FROM grp_member ORDER BY ref"):
        g = out.get(str(m["grp_id"]))
        if g:
            g["devices" if m["kind"] == "device" else "clients"].append(m["ref"])
    return list(out.values())


def _one(tx: Tx, gid: Any) -> dict:
    return next((g for g in listing(tx) if g["id"] == str(gid)), None) or {}


def create(db: Database, tenant_id: Any, name: Any, site_id: Any = None, color: Any = "blue", watch: Any = False,
           members: Any = None, user_id: Any = None, ip: str | None = None) -> dict:
    name = _name(name)
    if color not in COLORS:
        raise ServiceError("neznámá barva skupiny")
    refs = [_ref(m.get("kind"), m.get("ref")) for m in (members or [])[:MAX_BATCH] if isinstance(m, dict)]
    with tenant_scope(db, tenant_id) as tx:
        if site_id and not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        if int(tx.fetchone("SELECT count(*) AS n FROM grp")["n"]) >= MAX_GROUPS:
            raise ServiceError(f"skupin může být nejvýš {MAX_GROUPS}")
        if tx.fetchone("""SELECT 1 FROM grp WHERE lower(name) = lower(%(n)s)
                          AND (site_id IS NULL OR %(s)s::uuid IS NULL OR site_id = %(s)s::uuid)""",
                       {"n": name, "s": str(site_id) if site_id else None}):
            raise ServiceError(f"skupina „{name}“ už existuje")
        row = tx.fetchone(
            """INSERT INTO grp (tenant_id, site_id, name, color, watch, created_by)
               VALUES (%(t)s, %(s)s::uuid, %(n)s, %(c)s, %(w)s, %(u)s::uuid) RETURNING id""",
            {"t": str(tenant_id), "s": str(site_id) if site_id else None, "n": name, "c": color, "w": watch is True,
             "u": str(user_id) if user_id else None})
        for kind, ref in refs:
            tx.execute("""INSERT INTO grp_member (tenant_id, grp_id, kind, ref) VALUES (%(t)s, %(g)s, %(k)s, %(r)s)
                          ON CONFLICT DO NOTHING""", {"t": str(tenant_id), "g": str(row["id"]), "k": kind, "r": ref})
        audit(tx, "group.create", tenant_id=tenant_id, user_id=user_id, target=f"group:{row['id']}",
              after={"name": name, "site_id": str(site_id) if site_id else None, "color": color, "watch": watch is True,
                     "members": len(refs)}, ip=ip)
        return _one(tx, row["id"])


def update(db: Database, tenant_id: Any, gid: Any, data: dict, user_id: Any = None, ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        old = tx.fetchone("SELECT name, color, watch, rule, site_id FROM grp WHERE id = %(g)s FOR UPDATE", {"g": str(gid)})
        if not old:
            raise NotFound("skupina neexistuje")
        name = _name(data["name"]) if "name" in data else old["name"]
        color = data.get("color", old["color"])
        if color not in COLORS:
            raise ServiceError("neznámá barva skupiny")
        watch = data["watch"] is True if "watch" in data else old["watch"]
        rule = data.get("rule", old["rule"])
        if rule not in RULES:
            raise ServiceError("neznámé pravidlo provozu skupiny")
        if tx.fetchone("""SELECT 1 FROM grp WHERE lower(name) = lower(%(n)s) AND id <> %(g)s
                          AND (site_id IS NULL OR %(s)s::uuid IS NULL OR site_id = %(s)s::uuid)""",
                       {"n": name, "g": str(gid), "s": str(old["site_id"]) if old["site_id"] else None}):
            raise ServiceError(f"skupina „{name}“ už existuje")
        tx.execute("UPDATE grp SET name = %(n)s, color = %(c)s, watch = %(w)s, rule = %(r)s WHERE id = %(g)s",
                   {"n": name, "c": color, "w": watch, "r": rule, "g": str(gid)})
        audit(tx, "group.update", tenant_id=tenant_id, user_id=user_id, target=f"group:{gid}",
              before={"name": old["name"], "color": old["color"], "watch": old["watch"], "rule": old["rule"]},
              after={"name": name, "color": color, "watch": watch, "rule": rule}, ip=ip)
        return _one(tx, gid)


def delete(db: Database, tenant_id: Any, gid: Any, user_id: Any = None, ip: str | None = None) -> None:
    with tenant_scope(db, tenant_id) as tx:
        old = tx.fetchone("DELETE FROM grp WHERE id = %(g)s RETURNING name", {"g": str(gid)})
        if not old:
            raise NotFound("skupina neexistuje")
        audit(tx, "group.delete", tenant_id=tenant_id, user_id=user_id, target=f"group:{gid}", before={"name": old["name"]}, ip=ip)


def members(db: Database, tenant_id: Any, gid: Any, add: Any, remove: Any, user_id: Any = None,
            ip: str | None = None) -> dict:
    """Adds and removes members: add / remove = [{kind, ref}]."""
    plus = [_ref(m.get("kind"), m.get("ref")) for m in (add or [])[:MAX_BATCH] if isinstance(m, dict)]
    minus = [_ref(m.get("kind"), m.get("ref")) for m in (remove or [])[:MAX_BATCH] if isinstance(m, dict)]
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM grp WHERE id = %(g)s FOR UPDATE", {"g": str(gid)}):
            raise NotFound("skupina neexistuje")
        for kind, ref in plus:
            if kind == "device" and not tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s", {"d": ref}):
                raise NotFound("zařízení neexistuje")
            tx.execute("""INSERT INTO grp_member (tenant_id, grp_id, kind, ref) VALUES (%(t)s, %(g)s, %(k)s, %(r)s)
                          ON CONFLICT DO NOTHING""", {"t": str(tenant_id), "g": str(gid), "k": kind, "r": ref})
        for kind, ref in minus:
            tx.execute("DELETE FROM grp_member WHERE grp_id = %(g)s AND kind = %(k)s AND ref = %(r)s",
                       {"g": str(gid), "k": kind, "r": ref})
        audit(tx, "group.members", tenant_id=tenant_id, user_id=user_id, target=f"group:{gid}",
              after={"add": [f"{k}:{r}" for k, r in plus], "remove": [f"{k}:{r}" for k, r in minus]}, ip=ip)
        return _one(tx, gid)


def alerts(tx: Tx) -> list[dict]:
    """Clients of watched groups that stopped responding: [{tenant_id, device_id, kind, subject, severity, message}].
    Reported on the device where the client was last seen, otherwise on the site gateway. A group bound to a site
    watches the client only there."""
    rows = tx.fetchall(
        f"""SELECT c.tenant_id, c.mac, c.ip, c.port, g.name AS grp, s.name AS site,
                   coalesce(nullif(n.label, ''), nullif(c.hostname, ''), c.mac) AS name,
                   round(extract(epoch FROM now() - c.last_seen) / 60)::int AS mins,
                   coalesce((SELECT d.id FROM device d WHERE d.id = c.device_id AND d.state IN ('adopted', 'offline')),
                            (SELECT d.id FROM device d WHERE d.site_id = c.site_id AND d.state IN ('adopted', 'offline')
                             ORDER BY (d.role::text = 'gateway') DESC, d.created_at LIMIT 1)) AS device_id
            FROM grp g JOIN grp_member m ON m.grp_id = g.id AND m.kind = 'client'
                 JOIN client c ON c.tenant_id = g.tenant_id AND c.mac = m.ref AND (g.site_id IS NULL OR g.site_id = c.site_id)
                 JOIN site s ON s.id = c.site_id
                 LEFT JOIN client_note n ON n.tenant_id = c.tenant_id AND n.mac = c.mac
            WHERE g.watch AND c.last_seen < now() - interval '{WATCH_AFTER_MIN} minutes'
              AND c.last_seen > now() - interval '{WATCH_FORGET_DAYS} days'
              -- tentýž klient viděný čerstvě v jiné lokalitě zákazníka není pryč, jen se přestěhoval
              AND NOT EXISTS (SELECT 1 FROM client o WHERE o.tenant_id = c.tenant_id AND o.mac = c.mac
                              AND o.last_seen >= now() - interval '{WATCH_AFTER_MIN} minutes')
            ORDER BY c.mac, g.name""")
    out, seen = [], set()
    for r in rows:
        if r["device_id"] is None or r["mac"] in seen:
            continue
        seen.add(r["mac"])
        gone = f"{r['mins']} min" if r["mins"] < 120 else f"{r['mins'] // 60} h"
        out.append({"tenant_id": r["tenant_id"], "device_id": r["device_id"], "kind": "group_client_offline",
                    "subject": r["mac"], "severity": "warning",
                    "message": f"{r['name']} (skupina {r['grp']}) se {gone} neozývá"
                               + (f" – naposledy na portu {r['port']}" if r["port"] else "")
                               + (f", {r['ip']}" if r["ip"] else "")})
    return out
