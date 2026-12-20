"""Personal RouterOS accounts of controller users.

Everybody logging in to WinBox as "admin" makes the change history of a device useless. A controller user can have a
named account on the devices instead: for WinBox, and for the emergency when the controller is down (the account
lives on the device). The device's history then says who.

- **One name** per user (`ros_account`), proposed from the e-mail, the same in every tenant.
- **Where**: wherever the user has access (`scope` all – it follows the roles: a tenant added = accounts made, removed =
  accounts removed), or only in selected tenants.
- **Rights**: the role in the tenant → a built-in RouterOS group (GROUPS).
- **Password**: generated, another one for every tenant (`ros_account_tenant`, sealed with a context bound to the
  record). Only the owner can see it (after entering the controller password again; audited). An administrator cannot
  – they can only have a new one generated. The owner may set an own password; not the controller password.
- **Devices**: managed ones always. Monitored ones are otherwise never changed by the controller; the accounts are the
  one exception an operator can allow – globally and per site. Turning it off removes the accounts the controller
  made there.
- **Delivery**: `sync` compares what every device should have with what the controller put there
  (`ros_account_device`) and queues the `accounts` command; the password is decrypted only when the script is
  rendered for the device. Only users with the comment COMMENT are ever touched.
"""
from __future__ import annotations

import re
import secrets
from typing import Any

from . import routeros
from .auth import MANAGE, Principal
from .db import Database, Tx, operator_scope, tenant_scope
from .security import SealedSecret, SecretBox, verify_password
from .services import NotFound, ServiceError, audit, enqueue

GROUPS = {"superadmin": "full", "tenant_admin": "full", "technician": "write", "readonly": "read"}
RANK = {"full": 3, "write": 2, "read": 1}
COMMENT = "mtc user"
NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
KEY = "ros_accounts"                       # system_setting: {"monitored": bool}
_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no look-alikes (0 O 1 l I)
RETRY_MINUTES = 30                         # after a failed delivery


def _reserved(name: str) -> bool:
    return name in ("admin", "root", "system", routeros.API_USER) or name.startswith("mtc")


def _ctx(user_id: Any, tenant_id: Any) -> bytes:
    return f"rosacct:{user_id}:{tenant_id}".encode()


def generate() -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(20))


def suggest(tx: Tx, email: str, user_id: Any = None) -> str:
    """A name from the e-mail: karel.dvorak@… → kdvorak, info@… → info; made unique with a number."""
    local = re.sub(r"[^a-z0-9._-]", "", email.split("@")[0].lower())
    parts = [p for p in re.split(r"[._-]", local) if p]
    base = (parts[0][0] + parts[-1]) if len(parts) > 1 else (parts[0] if parts else "user")
    base = re.sub(r"^[^a-z]+", "", base)[:28] or "user"
    if len(base) < 3:
        base = (base + "user")[:28]
    name, n = base, 1
    while _reserved(name) or tx.fetchone("SELECT 1 FROM ros_account WHERE name = %(n)s AND user_id <> %(u)s",
                                         {"n": name, "u": str(user_id or "00000000-0000-0000-0000-000000000000")}):
        n += 1
        name = f"{base}{n}"
    return name


# --- what every device should have --------------------------------------------------------------------------------

def _global(tx: Tx) -> bool:
    r = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
    return bool(((r or {}).get("data") or {}).get("monitored"))


def _groups(tx: Tx) -> dict[str, dict[str, str]]:
    """{user: {tenant: RouterOS group}} of active users; a superadmin has `full` everywhere ("*")."""
    out: dict[str, dict[str, str]] = {}
    for r in tx.fetchall(
            """SELECT rb.user_id, rb.tenant_id, rb.role::text AS role FROM role_binding rb
               JOIN app_user u ON u.id = rb.user_id WHERE u.is_active AND rb.site_id IS NULL"""):
        g = GROUPS[r["role"]]
        t = str(r["tenant_id"]) if r["tenant_id"] else "*"
        cur = out.setdefault(str(r["user_id"]), {})
        if RANK[g] > RANK.get(cur.get(t, ""), 0):
            cur[t] = g
    return out


def _plan(tx: Tx) -> dict:
    """Everything the comparison needs, read in the operator scope (the job goes across tenants)."""
    accounts = {str(r["user_id"]): r for r in tx.fetchall("SELECT user_id, name, enabled, scope FROM ros_account")}
    groups = _groups(tx)
    per = {(str(r["user_id"]), str(r["tenant_id"])): r for r in tx.fetchall(
        "SELECT user_id, tenant_id, selected, rev, (ciphertext IS NOT NULL) AS has FROM ros_account_tenant")}
    glob = _global(tx)
    devices = tx.fetchall(
        """SELECT d.id, d.tenant_id, d.site_id, coalesce(d.identity, d.serial) AS name, (d.managed_at IS NOT NULL) AS managed,
                  s.ros_accounts AS site_mode, r.state
           FROM device d LEFT JOIN site s ON s.id = d.site_id LEFT JOIN ros_account_device r ON r.device_id = d.id
           WHERE d.state IN ('adopted', 'offline')""")
    return {"accounts": accounts, "groups": groups, "per": per, "glob": glob, "devices": devices}


def _group(plan: dict, uid: str, tid: str) -> str | None:
    g = plan["groups"].get(uid) or {}
    return g.get(tid) or g.get("*")


def _in_scope(plan: dict, uid: str, tid: str) -> bool:
    """The user's account belongs to the tenant: enabled, the user has a role there, and the scope covers it."""
    a = plan["accounts"].get(uid)
    if not a or not a["enabled"] or not _group(plan, uid, tid):
        return False
    return a["scope"] == "all" or bool((plan["per"].get((uid, tid)) or {}).get("selected"))


def _eligible(plan: dict, d: dict) -> bool:
    return bool(d["managed"] or (d["site_mode"] if d["site_mode"] is not None else plan["glob"]))


def _want(plan: dict, d: dict) -> dict:
    """{name: {"u", "g", "r"}} the device should have."""
    if not _eligible(plan, d):
        return {}
    tid, out = str(d["tenant_id"]), {}
    for uid, a in plan["accounts"].items():
        if _in_scope(plan, uid, tid):
            out[a["name"]] = {"u": uid, "g": _group(plan, uid, tid), "r": int((plan["per"].get((uid, tid)) or {}).get("rev") or 0)}
    return out


def _seal(tx: Tx, box: SecretBox, tenant_id: Any, user_id: Any, password: str, custom: bool) -> int:
    s = box.seal(password.encode(), _ctx(user_id, tenant_id))
    r = tx.fetchone(
        """INSERT INTO ros_account_tenant (tenant_id, user_id, wrapped_key, ciphertext, key_version, rev, custom, rotated_at)
           VALUES (%(t)s, %(u)s, %(w)s, %(c)s, %(v)s, 1, %(cu)s, now())
           ON CONFLICT (tenant_id, user_id) DO UPDATE SET wrapped_key = EXCLUDED.wrapped_key,
               ciphertext = EXCLUDED.ciphertext, key_version = EXCLUDED.key_version, custom = EXCLUDED.custom,
               rev = ros_account_tenant.rev + 1, rotated_at = now(), shown_at = NULL
           RETURNING rev""",
        {"t": str(tenant_id), "u": str(user_id), "w": s.wrapped_key, "c": s.ciphertext, "v": s.key_version, "cu": custom})
    return r["rev"]


def _password(tx: Tx, box: SecretBox, tenant_id: Any, user_id: Any) -> str | None:
    r = tx.fetchone("""SELECT wrapped_key, ciphertext, key_version FROM ros_account_tenant
                       WHERE tenant_id = %(t)s AND user_id = %(u)s AND ciphertext IS NOT NULL""",
                    {"t": str(tenant_id), "u": str(user_id)})
    if not r:
        return None
    return box.open(SealedSecret(bytes(r["wrapped_key"]), bytes(r["ciphertext"]), r["key_version"]),
                    _ctx(user_id, tenant_id)).decode()


def sync(db: Database, box: SecretBox) -> int:
    """Brings the devices to what they should have: makes missing passwords, queues the `accounts` command where a
    device differs. Returns the number of commands queued. Safe to run any time (the worker does, and every change
    of an account, a role or the settings calls it)."""
    with operator_scope(db) as tx:
        plan = _plan(tx)
    # passwords for every account/tenant pair that is in scope and has none yet
    need: dict[str, list[str]] = {}
    tenants = {str(d["tenant_id"]) for d in plan["devices"]}
    for uid in plan["accounts"]:
        for tid in tenants:
            if _in_scope(plan, uid, tid) and not (plan["per"].get((uid, tid)) or {}).get("has"):
                need.setdefault(tid, []).append(uid)
    for tid, uids in need.items():
        with tenant_scope(db, tid) as tx:
            for uid in uids:
                if not tx.fetchone("""SELECT 1 FROM ros_account_tenant WHERE tenant_id = %(t)s AND user_id = %(u)s
                                      AND ciphertext IS NOT NULL""", {"t": tid, "u": uid}):
                    _seal(tx, box, tid, uid, generate(), False)
    if need:
        with operator_scope(db) as tx:
            plan = _plan(tx)
    n = 0
    by_tenant: dict[str, list[tuple[dict, dict]]] = {}
    for d in plan["devices"]:
        want, have = _want(plan, d), d["state"] or {}
        if want != have:
            by_tenant.setdefault(str(d["tenant_id"]), []).append((d, want))
    for tid, items in by_tenant.items():
        with tenant_scope(db, tid) as tx:
            for d, want in items:
                busy = tx.fetchone(
                    """SELECT 1 FROM device_command WHERE device_id = %(d)s AND kind = 'accounts'
                       AND (status IN ('queued', 'sent')
                            OR (status = 'failed' AND finished_at > now() - make_interval(mins => %(m)s)))""",
                    {"d": str(d["id"]), "m": RETRY_MINUTES})
                if busy:
                    continue
                drop = sorted(set(d["state"] or {}) - set(want))
                enqueue(tx, tid, d["id"], "accounts", {"want": want, "drop": drop})
                audit(tx, "ros_account.push", tenant_id=tid, target=f"device:{d['id']}",
                      before={"accounts": {k: v.get("g") for k, v in (d["state"] or {}).items()}},
                      after={"accounts": {k: v["g"] for k, v in want.items()}, "drop": drop})
                n += 1
    return n


def render(tx: Tx, box: SecretBox, cmd: dict, dev: dict) -> str:
    """The script for the device. Touches only users with the comment COMMENT; a user of the same name made by hand
    is left alone. Passwords are decrypted here, never stored in the command."""
    p = cmd["params"] or {}
    tenant_id = tx.fetchone("SELECT tenant_id FROM device WHERE id = %(d)s", {"d": str(dev["id"])})["tenant_id"]
    lines = ["{"]
    for name in p.get("drop") or []:
        if NAME_RE.match(str(name)):
            lines.append(f"/user remove [find name={routeros.q(name)} comment={routeros.q(COMMENT)}]")
    for name, w in sorted((p.get("want") or {}).items()):
        if not NAME_RE.match(str(name)) or w.get("g") not in RANK:
            continue
        pw = _password(tx, box, tenant_id, w.get("u"))
        if not pw:
            continue
        n, g, q = routeros.q(name), w["g"], routeros.q(pw)
        lines.append(f":if ([:len [/user find name={n}]] = 0) do={{ /user add name={n} group={g} password={q} "
                     f"comment={routeros.q(COMMENT)} }} else={{ /user set [find name={n} comment={routeros.q(COMMENT)}] "
                     f"group={g} password={q} }}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def applied(tx: Tx, tenant_id: Any, device_id: Any, params: dict) -> None:
    """The device confirmed the `accounts` command: remember what it has now."""
    tx.execute(
        """INSERT INTO ros_account_device (device_id, tenant_id, state) VALUES (%(d)s, %(t)s, %(s)s)
           ON CONFLICT (device_id) DO UPDATE SET state = EXCLUDED.state, updated_at = now()""",
        {"d": str(device_id), "t": str(tenant_id), "s": (params or {}).get("want") or {}})


# --- administration ------------------------------------------------------------------------------------------------

def _status(plan: dict, uid: str, name: str | None) -> dict[str, dict]:
    """{tenant: {total, ok, pending, skipped}} – devices of the tenant and how the user's account stands on them."""
    out: dict[str, dict] = {}
    for d in plan["devices"]:
        tid = str(d["tenant_id"])
        st = out.setdefault(tid, {"total": 0, "ok": 0, "pending": [], "skipped": 0})
        st["total"] += 1
        if not name or not _in_scope(plan, uid, tid):
            continue
        if not _eligible(plan, d):
            st["skipped"] += 1
            continue
        want = _want(plan, d).get(name)
        if want and (d["state"] or {}).get(name) == want:
            st["ok"] += 1
        else:
            st["pending"].append(d["name"])
    return out


def _user(tx: Tx, user_id: Any) -> dict:
    u = tx.fetchone("SELECT id, email, is_active FROM app_user WHERE id = %(u)s", {"u": str(user_id)})
    if not u:
        raise NotFound("uživatel neexistuje")
    return u


def view(db: Database, user_id: Any, actor: Principal) -> dict:
    """The account of a user with its state per tenant. A superadmin sees any user, everybody themselves; of the
    tenants only those the viewer may see. Never a password."""
    if not actor.superadmin and str(user_id) != str(actor.user_id):
        raise NotFound("uživatel neexistuje")
    with operator_scope(db) as tx:
        u = _user(tx, user_id)
        plan = _plan(tx)
        uid = str(u["id"])
        a = plan["accounts"].get(uid)
        names = {str(r["id"]): r["name"] for r in tx.fetchall("SELECT id, name FROM tenant ORDER BY name")}
        st = _status(plan, uid, a["name"] if a else None)
        tenants = []
        for tid, tname in names.items():
            g = _group(plan, uid, tid)
            if not g:
                continue
            per = plan["per"].get((uid, tid)) or {}
            s = st.get(tid) or {"total": 0, "ok": 0, "pending": [], "skipped": 0}
            tenants.append({"tenant_id": tid, "tenant": tname, "group": g, "selected": bool(per.get("selected")),
                            "in_scope": _in_scope(plan, uid, tid), "devices": s["total"], "ok": s["ok"],
                            "pending": s["pending"][:5], "pending_n": len(s["pending"]), "skipped": s["skipped"]})
        return {"user_id": uid, "email": u["email"], "exists": bool(a), "name": a["name"] if a else suggest(tx, u["email"], uid),
                "enabled": bool(a and a["enabled"]), "scope": a["scope"] if a else "all", "tenants": tenants,
                "can_edit": actor.superadmin}


def save(db: Database, box: SecretBox, actor: Principal, user_id: Any, data: dict, ip: str | None = None) -> dict:
    """Creates or changes the account of a user (superadmin). {enabled, name, scope, tenants: [selected ids]}."""
    if not actor.superadmin:
        raise NotFound("uživatel neexistuje")
    name = str(data.get("name") or "").strip().lower()
    scope = "selected" if data.get("scope") == "selected" else "all"
    enabled = data.get("enabled") is not False
    chosen = {str(t) for t in (data.get("tenants") or [])}
    if not NAME_RE.match(name):
        raise ServiceError("jméno účtu: 3–32 znaků, malá písmena, číslice, tečka, pomlčka; začíná písmenem")
    if _reserved(name):
        raise ServiceError(f"jméno {name} je vyhrazené – zvol jiné")
    with operator_scope(db) as tx:
        u = _user(tx, user_id)
        uid = str(u["id"])
        if tx.fetchone("SELECT 1 FROM ros_account WHERE name = %(n)s AND user_id <> %(u)s", {"n": name, "u": uid}):
            raise ServiceError(f"jméno {name} už má jiný uživatel")
        old = tx.fetchone("SELECT name, enabled, scope FROM ros_account WHERE user_id = %(u)s", {"u": uid})
        tx.execute(
            """INSERT INTO ros_account (user_id, name, enabled, scope, updated_by) VALUES (%(u)s, %(n)s, %(e)s, %(s)s, %(by)s)
               ON CONFLICT (user_id) DO UPDATE SET name = EXCLUDED.name, enabled = EXCLUDED.enabled,
                   scope = EXCLUDED.scope, updated_by = EXCLUDED.updated_by, updated_at = now()""",
            {"u": uid, "n": name, "e": enabled, "s": scope, "by": actor.user_id})
        known = {str(r["id"]) for r in tx.fetchall("SELECT id FROM tenant")}
        for tid in known:
            tx.execute(
                """INSERT INTO ros_account_tenant (tenant_id, user_id, selected) VALUES (%(t)s, %(u)s, %(s)s)
                   ON CONFLICT (tenant_id, user_id) DO UPDATE SET selected = EXCLUDED.selected""",
                {"t": tid, "u": uid, "s": tid in chosen})
        audit(tx, "ros_account.save", user_id=actor.user_id, target=f"user:{uid}", before=dict(old) if old else None,
              after={"name": name, "enabled": enabled, "scope": scope, "tenants": sorted(chosen & known)}, ip=ip)
    sync(db, box)
    return view(db, user_id, actor)


def reset(db: Database, box: SecretBox, actor: Principal, user_id: Any, tenant_id: Any = None,
          ip: str | None = None) -> int:
    """New generated passwords for the user's account – in one tenant, or in all (superadmin). Nobody is shown them;
    the owner reads them in the profile. A tenant administrator may do it for their tenant."""
    if tenant_id is None and not actor.superadmin:
        raise ServiceError("heslo pro všechny tenanty může vygenerovat jen superadmin")
    if tenant_id is not None and not actor.can(tenant_id, MANAGE):
        raise NotFound("tenant neexistuje")
    with operator_scope(db) as tx:
        u = _user(tx, user_id)
        plan = _plan(tx)
        uid = str(u["id"])
        if uid not in plan["accounts"]:
            raise ServiceError("uživatel nemá účet na zařízeních")
        tids = [str(tenant_id)] if tenant_id is not None else [str(r["id"]) for r in tx.fetchall("SELECT id FROM tenant")]
        tids = [t for t in tids if _in_scope(plan, uid, t)]
    if not tids:
        raise ServiceError("účet v tomto tenantovi není")
    for tid in tids:
        with tenant_scope(db, tid) as tx:
            _seal(tx, box, tid, uid, generate(), False)
            audit(tx, "ros_account.reset", tenant_id=tid, user_id=actor.user_id, target=f"user:{uid}", ip=ip)
    sync(db, box)
    return len(tids)


def tenant_view(db: Database, tenant_id: Any) -> list[dict]:
    """For the tenant's user list: {user_id, name, group, ok, pending_n, skipped} of users with an account here."""
    with operator_scope(db) as tx:
        plan = _plan(tx)
    tid, out = str(tenant_id), []
    for uid, a in plan["accounts"].items():
        if not _in_scope(plan, uid, tid):
            continue
        s = _status(plan, uid, a["name"]).get(tid) or {"ok": 0, "pending": [], "skipped": 0}
        out.append({"user_id": uid, "name": a["name"], "group": _group(plan, uid, tid), "ok": s["ok"],
                    "pending_n": len(s["pending"]), "skipped": s["skipped"]})
    return out


# --- the owner ----------------------------------------------------------------------------------------------------

def mine(db: Database, actor: Principal) -> dict:
    """The owner's accounts per tenant – without the passwords (reveal shows one)."""
    v = view(db, actor.user_id, actor)
    with operator_scope(db) as tx:
        meta = {str(r["tenant_id"]): r for r in tx.fetchall(
            """SELECT tenant_id, shown_at, rotated_at, custom, (ciphertext IS NOT NULL) AS has FROM ros_account_tenant
               WHERE user_id = %(u)s""", {"u": actor.user_id})}
    rows = []
    for t in v["tenants"]:
        if not t["in_scope"]:
            continue
        m = meta.get(t["tenant_id"]) or {}
        rows.append(dict(t, has_password=bool(m.get("has")), shown_at=m.get("shown_at"), rotated_at=m.get("rotated_at"),
                         custom=bool(m.get("custom")),
                         # for monitored devices where the controller may not make the account
                         command=(f'/user add name={v["name"]} group={t["group"]} password="TVOJE-HESLO" '
                                  f'comment="{COMMENT}"') if t["skipped"] else None))
    return {"exists": v["exists"], "enabled": v["enabled"], "name": v["name"], "tenants": rows, "can_edit": v["can_edit"]}


def _check_owner(db: Database, actor: Principal, password: str, action: str, tenant_id: Any, ip: str | None) -> None:
    """The owner proves it is them with the controller password. A failure is audited (committed) before the error."""
    failed = False
    with db.transaction() as tx:
        u = tx.fetchone("SELECT password_hash FROM app_user WHERE id = %(u)s", {"u": actor.user_id})
        if not u or not verify_password(password or "", u["password_hash"]):
            audit(tx, f"ros_account.{action}_failed", user_id=actor.user_id, target=f"user:{actor.user_id}",
                  after={"tenant_id": str(tenant_id) if tenant_id else None}, ip=ip)
            failed = True
    if failed:
        raise ServiceError("heslo do controlleru nesouhlasí")


def _own_tenants(db: Database, actor: Principal, tenant_id: Any) -> list[str]:
    with operator_scope(db) as tx:
        plan = _plan(tx)
        tids = [str(tenant_id)] if tenant_id else [str(r["id"]) for r in tx.fetchall("SELECT id FROM tenant")]
    tids = [t for t in tids if _in_scope(plan, str(actor.user_id), t)]
    if not tids:
        raise NotFound("účet v tomto tenantovi není")
    return tids


def reveal(db: Database, box: SecretBox, actor: Principal, tenant_id: Any, password: str, ip: str | None = None) -> str:
    """The owner's password for one tenant. Requires the controller password again; every look is audited."""
    _check_owner(db, actor, password, "reveal", tenant_id, ip)
    tid = _own_tenants(db, actor, tenant_id)[0]
    with tenant_scope(db, tid) as tx:
        pw = _password(tx, box, tid, actor.user_id)
        if not pw:
            raise ServiceError("heslo ještě není vygenerované – zkus to za chvíli")
        tx.execute("UPDATE ros_account_tenant SET shown_at = now() WHERE tenant_id = %(t)s AND user_id = %(u)s",
                   {"t": tid, "u": actor.user_id})
        audit(tx, "ros_account.reveal", tenant_id=tid, user_id=actor.user_id, target=f"user:{actor.user_id}", ip=ip)
    return pw


def set_password(db: Database, box: SecretBox, actor: Principal, tenant_id: Any, password: str, new: str | None,
                 ip: str | None = None) -> int:
    """The owner sets an own password (`new`) or has new ones generated (None) – for one tenant or for all of theirs.
    An own password must not be the controller password."""
    _check_owner(db, actor, password, "password", tenant_id, ip)
    if new is not None:
        if not 12 <= len(new) <= 64 or not routeros._SAFE.fullmatch(new):
            raise ServiceError("vlastní heslo: 12–64 znaků, jen písmena bez diakritiky, číslice a běžné znaky")
        if new == password:
            raise ServiceError("heslo na zařízení nesmí být stejné jako heslo do controlleru")
    tids = _own_tenants(db, actor, tenant_id)
    for tid in tids:
        with tenant_scope(db, tid) as tx:
            _seal(tx, box, tid, actor.user_id, new if new is not None else generate(), new is not None)
            audit(tx, "ros_account.password", tenant_id=tid, user_id=actor.user_id, target=f"user:{actor.user_id}",
                  after={"custom": new is not None}, ip=ip)
    sync(db, box)
    return len(tids)


# --- monitored devices: where the controller may make the accounts ---------------------------------------------------

def settings_get(db: Database) -> dict:
    with operator_scope(db) as tx:
        sites = tx.fetchall(
            """SELECT s.id AS site_id, s.name AS site, t.name AS tenant, s.ros_accounts AS mode,
                      (SELECT count(*) FROM device d WHERE d.site_id = s.id AND d.state IN ('adopted', 'offline')
                         AND d.managed_at IS NULL) AS monitored
               FROM site s JOIN tenant t ON t.id = s.tenant_id ORDER BY t.name, s.name""")
        return {"monitored": _global(tx), "sites": sites}


def settings_set(db: Database, box: SecretBox, actor: Principal, data: dict, ip: str | None = None) -> dict:
    """{monitored: bool, sites: {site id: true | false | null}} – superadmin."""
    if not actor.superadmin:
        raise NotFound("nenalezeno")
    with operator_scope(db) as tx:
        before = {"monitored": _global(tx)}
        after: dict[str, Any] = {}
        if "monitored" in data:
            after["monitored"] = data["monitored"] is True
            tx.execute("""INSERT INTO system_setting (key, data) VALUES (%(k)s, %(d)s)
                          ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()""",
                       {"k": KEY, "d": {"monitored": after["monitored"]}})
        sites = data.get("sites") if isinstance(data.get("sites"), dict) else {}
        for sid, mode in sites.items():
            if mode not in (True, False, None):
                raise ServiceError("volba lokality musí být povoleno, zakázáno nebo podle globálního")
            r = tx.fetchone("UPDATE site SET ros_accounts = %(m)s WHERE id = %(s)s RETURNING tenant_id",
                            {"m": mode, "s": str(sid)})
            if not r:
                raise NotFound("lokalita neexistuje")
        if sites:
            after["sites"] = {str(k): v for k, v in sites.items()}
        audit(tx, "ros_account.settings", user_id=actor.user_id, target="system:ros_accounts", before=before, after=after, ip=ip)
    sync(db, box)
    return settings_get(db)
