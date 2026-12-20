"""Admin API (`/api/admin/…`) and the static admin UI (`/`).

Every request except login requires a valid session with completed MFA.
Changing requests (POST) additionally require the X-CSRF-Token header.
Permissions are checked per tenant (Principal.can) and data are read in tenant_scope,
so even a bug in the permission check does not give access to another tenant's data (RLS).
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .. import auth, health, ros_versions, rosaccounts, services
from ..auth import MANAGE, OPERATE, READ, AuthError, Principal
from ..db import operator_scope, tenant_scope
from ..services import NotFound, ServiceError, audit
from .app import client_ip, get_state, json_response

COOKIE = "mtc_session"
STATIC = Path(__file__).resolve().parent / "static"
_STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript",
                 ".css": "text/css"}

# --- login rate limit (in process memory) -----------------------------------

_attempts: dict[str, deque] = defaultdict(deque)
LOGIN_PER_MINUTE = 10


def _rate_limited(key: str) -> bool:
    now = time.monotonic()
    if len(_attempts) > 5000:
        # many different addresses: drop old keys so the dictionary does not grow without bound
        for k in [k for k, v in _attempts.items() if not v or now - v[-1] > 60]:
            del _attempts[k]
    q = _attempts[key]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= LOGIN_PER_MINUTE:
        return True
    q.append(now)
    return False


# --- helpers ------------------------------------------------------------------


def _err(status: int, detail: str) -> Response:
    return json_response({"detail": detail}, status)


async def _json(request: Request, limit: int = 65536) -> dict:
    raw = await request.body()
    return services.parse_json_body(raw, limit)


def _uuid(v: Any) -> str:
    try:
        return str(uuid.UUID(str(v)))
    except ValueError as e:
        raise NotFound("neplatné ID") from e


async def _principal(request: Request) -> Principal | None:
    st = get_state(request)
    return await run_in_threadpool(auth.load_principal, st.db, request.cookies.get(COOKIE))


def endpoint(action: str | None, mfa: bool = True) -> Callable:
    """Decorator: verifies the session, MFA, CSRF and (if the path has a tenant) permissions."""

    def deco(fn: Callable) -> Callable:
        async def wrapper(request: Request) -> Response:
            p = await _principal(request)
            if not p:
                return _err(401, "nepřihlášen")
            if mfa and not p.mfa_ok:
                return _err(401, "vyžadováno MFA")
            if request.method != "GET" and not auth.check_csrf(p, request.headers.get("x-csrf-token")):
                return _err(403, "chybí nebo nesedí CSRF token")
            tid = request.path_params.get("tenant_id")
            if tid is not None:
                try:
                    tid = _uuid(tid)
                except NotFound:
                    return _err(404, "nenalezeno")
                if action and not p.can(tid, action):
                    return _err(404, "nenalezeno")  # we do not reveal the existence of other tenants
            try:
                return await fn(request, p, tid)
            except NotFound as e:
                return _err(404, str(e))
            except (ServiceError, AuthError) as e:
                return _err(400, str(e))

        return wrapper

    return deco


# --- login -----------------------------------------------------------------


async def login(request: Request) -> Response:
    st = get_state(request)
    ip = client_ip(request) or "?"
    if _rate_limited(f"ip:{ip}"):
        return _err(429, "příliš mnoho pokusů, zkus to za minutu")
    try:
        data = await _json(request)
        token, info = await run_in_threadpool(
            auth.login, st.db, str(data.get("email", "")), str(data.get("password", "")),
            st.settings.web.session_hours, ip)
    except (AuthError, ServiceError) as e:
        return _err(401, str(e))
    p = await run_in_threadpool(auth.load_principal, st.db, token)
    resp = json_response({"mfa": info["mfa"], "csrf": p.csrf})
    resp.set_cookie(COOKIE, token, max_age=st.settings.web.session_hours * 3600, path="/",
                    secure=True, httponly=True, samesite="strict")
    return resp


@endpoint(None, mfa=False)
async def mfa_setup(request: Request, p: Principal, _t) -> Response:
    st = get_state(request)
    return json_response(await run_in_threadpool(auth.mfa_setup, st.db, st.box, p))


@endpoint(None, mfa=False)
async def mfa_verify(request: Request, p: Principal, _t) -> Response:
    st = get_state(request)
    if _rate_limited(f"mfa:{p.user_id}"):
        return _err(429, "příliš mnoho pokusů, zkus to za minutu")
    data = await _json(request)
    try:
        await run_in_threadpool(auth.mfa_verify, st.db, st.box, p, str(data.get("code", "")),
                                client_ip(request))
    except AuthError as e:
        return _err(401, str(e))
    return json_response({"ok": True})


@endpoint(None, mfa=False)
async def logout(request: Request, p: Principal, _t) -> Response:
    await run_in_threadpool(auth.logout, get_state(request).db, p)
    resp = json_response({"ok": True})
    resp.delete_cookie(COOKIE, path="/")
    return resp


@endpoint(None, mfa=False)
async def me(request: Request, p: Principal, _t) -> Response:
    return json_response({"id": str(p.user_id), "email": p.email, "mfa_ok": p.mfa_ok, "csrf": p.csrf,
                          "superadmin": p.superadmin, "tenants": p.tenant_roles,
                          "mode": "local" if get_state(request).settings.tunnel.local else "remote",
                          "defaults": get_state(request).settings.site_defaults.model_dump()})


@endpoint(None)
async def my_password(request: Request, p: Principal, _t) -> Response:
    from .. import users

    if _rate_limited(f"pw:{p.user_id}"):
        return _err(429, "příliš mnoho pokusů, zkus to za minutu")
    data = await _json(request)
    await run_in_threadpool(users.change_password, get_state(request).db, p, str(data.get("old", "")),
                            str(data.get("new", "")), client_ip(request))
    return json_response({"ok": True})


@endpoint(None)
async def user_mfa_reset(request: Request, p: Principal, _t) -> Response:
    from .. import users

    if not p.superadmin:
        return _err(404, "nenalezeno")
    uid = str(_uuid(request.path_params["user_id"]))
    await run_in_threadpool(users.reset_mfa, get_state(request).db, uid, p, client_ip(request))
    return json_response({"ok": True})


@endpoint(MANAGE)
async def tenant_users(request: Request, p: Principal, tid: str) -> Response:
    from .. import users

    st = get_state(request)
    if request.method == "POST":
        data = await _json(request)
        res = await run_in_threadpool(users.add_user, st.db, tid, str(data.get("email", "")),
                                      str(data.get("role", "")), p, client_ip(request))
        await run_in_threadpool(rosaccounts.sync, st.db, st.box)      # a role in a tenant = the account on its devices
        return json_response(res, 201)
    rows = await run_in_threadpool(users.list_users, st.db, tid)
    acc = {a["user_id"]: a for a in await run_in_threadpool(rosaccounts.tenant_view, st.db, tid)}
    return json_response([dict(r, ros_account=acc.get(str(r["id"]))) for r in rows])


@endpoint(MANAGE)
async def tenant_user(request: Request, p: Principal, tid: str) -> Response:
    from .. import users

    st = get_state(request)
    uid = str(_uuid(request.path_params["user_id"]))
    if request.method == "DELETE":
        await run_in_threadpool(users.remove_user, st.db, tid, uid, p, client_ip(request))
    else:
        data = await _json(request)
        await run_in_threadpool(users.set_role, st.db, tid, uid, str(data.get("role", "")), p, client_ip(request))
    await run_in_threadpool(rosaccounts.sync, st.db, st.box)          # the group changes / the account goes away
    return json_response({"ok": True})


# --- personal RouterOS accounts of controller users (rosaccounts.py) ------------------------------------------------

@endpoint(None)
async def user_ros_account(request: Request, p: Principal, _t) -> Response:
    """The account of a user on the devices: a superadmin sees and changes any, everybody sees their own."""
    st = get_state(request)
    uid = str(_uuid(request.path_params["user_id"]))
    if request.method == "PUT":
        return json_response(await run_in_threadpool(rosaccounts.save, st.db, st.box, p, uid, await _json(request),
                                                     client_ip(request)))
    return json_response(await run_in_threadpool(rosaccounts.view, st.db, uid, p))


@endpoint(None)
async def user_ros_account_reset(request: Request, p: Principal, _t) -> Response:
    """New generated passwords (nobody is shown them): {tenant_id} for one tenant, without it for all (superadmin)."""
    st = get_state(request)
    uid = str(_uuid(request.path_params["user_id"]))
    data = await _json(request)
    tid = str(_uuid(data["tenant_id"])) if data.get("tenant_id") else None
    n = await run_in_threadpool(rosaccounts.reset, st.db, st.box, p, uid, tid, client_ip(request))
    return json_response({"ok": True, "tenants": n})


@endpoint(None)
async def my_ros_accounts(request: Request, p: Principal, _t) -> Response:
    return json_response(await run_in_threadpool(rosaccounts.mine, get_state(request).db, p))


@endpoint(None)
async def my_ros_account_reveal(request: Request, p: Principal, _t) -> Response:
    """The owner's password for one tenant, after the controller password again."""
    if _rate_limited(f"rosacct:{p.user_id}"):
        return _err(429, "příliš mnoho pokusů, zkus to za minutu")
    st = get_state(request)
    data = await _json(request)
    pw = await run_in_threadpool(rosaccounts.reveal, st.db, st.box, p, str(_uuid(data.get("tenant_id") or "")),
                                 str(data.get("password", "")), client_ip(request))
    return json_response({"password": pw})


@endpoint(None)
async def my_ros_account_password(request: Request, p: Principal, _t) -> Response:
    """The owner sets an own password ({new}) or has new ones generated; {tenant_id} or all of theirs."""
    if _rate_limited(f"rosacct:{p.user_id}"):
        return _err(429, "příliš mnoho pokusů, zkus to za minutu")
    st = get_state(request)
    data = await _json(request)
    tid = str(_uuid(data["tenant_id"])) if data.get("tenant_id") else None
    new = str(data["new"]) if data.get("new") else None
    n = await run_in_threadpool(rosaccounts.set_password, st.db, st.box, p, tid, str(data.get("password", "")), new,
                                client_ip(request))
    return json_response({"ok": True, "tenants": n})


@endpoint(None)
async def ros_account_settings(request: Request, p: Principal, _t) -> Response:
    """Where the controller may make the accounts on monitored devices: globally and per site (superadmin)."""
    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    if request.method == "PUT":
        return json_response(await run_in_threadpool(rosaccounts.settings_set, st.db, st.box, p, await _json(request),
                                                     client_ip(request)))
    return json_response(await run_in_threadpool(rosaccounts.settings_get, st.db))


_BACKUP_NAME = re.compile(r"^mtc-[A-Za-z0-9-]{1,40}-\d{8}-\d{6}\.mtcbak$")


@endpoint(None)
async def system_backups(request: Request, p: Principal, _t) -> Response:
    """Controller backups (superadmin): list, state, request a backup now."""
    from .. import sysbackup

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    data_dir, bdir = st.settings.paths.data_dir, st.settings.backup.dir
    if request.method == "POST":
        req = sysbackup.request_path(data_dir)
        if req.exists():
            return _err(409, "záloha už čeká na spuštění")

        def q():
            with operator_scope(st.db) as tx:
                audit(tx, "system.backup_request", user_id=p.user_id, target="system:backup", ip=client_ip(request))
            fd = os.open(req, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            with os.fdopen(fd, "w") as fh:
                json.dump({"user": p.email}, fh)

        await run_in_threadpool(q)
        return json_response({"ok": True})
    from .. import backupplan, cloudbackup, sysalerts

    def q():
        return backupplan.load(st.db, st.settings.backup.keep), cloudbackup.listing(st.db)

    plan, targets = await run_in_threadpool(q)
    return json_response({"backups": await run_in_threadpool(sysbackup.listing, bdir),
                          "status": sysbackup.read_status(data_dir), "pending": sysbackup.request_path(data_dir).exists(),
                          "dir": str(bdir), "keep": plan["keep"], "plan": plan, "targets": targets,
                          "max_gap_hours": backupplan.max_gap_hours(plan),
                          "alerts": sysalerts.read(st.settings)})


@endpoint(None)
async def system_backup_plan(request: Request, p: Principal, _t) -> Response:
    """Controller backup plan (time, days, how many to keep) – the timer follows it by itself."""
    from .. import backupplan

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    data = await _json(request)
    plan = await run_in_threadpool(backupplan.save, st.db, data, p.user_id, client_ip(request),
                                   st.settings.backup.keep)
    return json_response({"plan": plan})


@endpoint(None)
async def system_backup_targets(request: Request, p: Principal, _t) -> Response:
    """Cloud backup targets: list / add."""
    from .. import cloudbackup

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    if request.method == "POST":
        data = await _json(request)
        tid = await run_in_threadpool(cloudbackup.create, st.db, st.box, data, p.user_id, client_ip(request))
        return json_response({"id": tid})
    return json_response({"targets": await run_in_threadpool(cloudbackup.listing, st.db)})


@endpoint(None)
async def system_backup_target(request: Request, p: Principal, _t) -> Response:
    """One target: edit, delete and actions (login, verify, send now)."""
    from .. import cloudbackup

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    tid = str(_uuid(request.path_params["target_id"]))
    action = request.path_params.get("action")
    ip = client_ip(request)
    if action is None:
        if request.method == "DELETE":
            await run_in_threadpool(cloudbackup.delete, st.db, tid, p.user_id, ip)
        else:
            data = await _json(request)
            await run_in_threadpool(cloudbackup.update, st.db, st.box, tid, data, p.user_id, ip)
        return json_response({"ok": True})
    if action == "auth":
        return json_response(await run_in_threadpool(cloudbackup.device_start, st.db, st.box, tid, p.user_id, ip))
    if action == "poll":
        return json_response(await run_in_threadpool(cloudbackup.device_poll, st.db, st.box, tid))
    if action == "code":
        # Dropbox: the code the admin copied from the Dropbox page after approval
        data = await _json(request)
        try:
            return json_response(await run_in_threadpool(cloudbackup.auth_code, st.db, st.box, tid, data.get("code"),
                                                         p.user_id, ip))
        except cloudbackup.CloudError as e:
            return _err(502, str(e))
    if action == "check":
        try:
            where = await run_in_threadpool(cloudbackup.check, st.db, st.box, tid)
        except cloudbackup.CloudError as e:
            return _err(502, str(e))
        return json_response({"ok": True, "where": where})
    if action == "verify":
        try:
            return json_response(await run_in_threadpool(cloudbackup.verify, st.db, st.box, tid, st.settings.backup.dir,
                                                         cloudbackup.http, p.user_id, ip))
        except cloudbackup.CloudError as e:
            return _err(502, str(e))
    if action == "upload":
        await run_in_threadpool(cloudbackup.request_upload, st.db, tid, p.user_id, ip)
        return json_response({"ok": True})
    return _err(404, "nenalezeno")


@endpoint(None)
async def system_notify_targets(request: Request, p: Principal, _t) -> Response:
    """Notification targets (Telegram, Slack, Talk, e-mail, webhook): list / add. Operator only."""
    from .. import notifytargets

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    if request.method == "POST":
        data = await _json(request)
        tid = await run_in_threadpool(notifytargets.create, st.db, st.box, st.settings, data, p.user_id, client_ip(request))
        return json_response({"id": tid})

    def q():
        with operator_scope(st.db) as tx:
            tenants = tx.fetchall("SELECT id, name FROM tenant ORDER BY name")
        return {"targets": notifytargets.listing(st.db, st.settings), "tenants": tenants,
                "kinds": list(notifytargets.KINDS), "language": st.settings.language}

    return json_response(await run_in_threadpool(q))


@endpoint(None)
async def system_notify_target(request: Request, p: Principal, _t) -> Response:
    """One notification target: edit, delete, test message (POST …/test)."""
    from .. import notifytargets

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    tid = str(_uuid(request.path_params["target_id"]))
    ip = client_ip(request)
    if request.path_params.get("action") == "test":
        await run_in_threadpool(notifytargets.test, st.db, st.box, st.settings, tid, p.user_id, ip)
    elif request.path_params.get("action"):
        return _err(404, "nenalezeno")
    elif request.method == "DELETE":
        await run_in_threadpool(notifytargets.delete, st.db, tid, p.user_id, ip)
    else:
        await run_in_threadpool(notifytargets.update, st.db, st.box, st.settings, tid, await _json(request), p.user_id, ip)
    return json_response({"ok": True})


@endpoint(None)
async def system_backup_download(request: Request, p: Principal, _t) -> Response:
    from starlette.responses import FileResponse

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    name = request.path_params["name"]
    path = st.settings.backup.dir / name
    if not _BACKUP_NAME.match(name) or not path.is_file():
        return _err(404, "záloha neexistuje")

    def q():
        with operator_scope(st.db) as tx:
            audit(tx, "system.backup_download", user_id=p.user_id, target="system:backup", after={"file": name},
                  ip=client_ip(request))

    await run_in_threadpool(q)
    return FileResponse(path, media_type="application/octet-stream", filename=name,
                        headers={"Cache-Control": "no-store"})


@endpoint(None)
async def system_tls(request: Request, p: Principal, _t) -> Response:
    """HTTPS certificate (superadmin): slot state; POST = a request for root (mtc-tls.path)."""
    from .. import tlscfg

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    s = st.settings
    data_dir, hosts = s.paths.data_dir, tlscfg.hosts_of(s)
    if request.method == "POST":
        if tlscfg.request_path(data_dir).exists():
            return _err(409, "změna certifikátu už probíhá")
        data = await _json(request, limit=3 * tlscfg.MAX_PEM)
        try:
            req = tlscfg.check_request(data, local=s.tunnel.local, hosts=hosts)
        except tlscfg.TlsError as e:
            return _err(400, str(e))

        def q():
            with operator_scope(st.db) as tx:
                audit(tx, "system.tls_request", user_id=p.user_id, target="system:tls",
                      after={"action": req["action"], "slots": req["slots"], "email": req.get("email")},
                      ip=client_ip(request))
            tlscfg.write_request(data_dir, {k: v for k, v in req.items() if k != "warnings"} | {"user": p.email})

        await run_in_threadpool(q)
        return json_response({"ok": True, "warnings": req.get("warnings") or []})
    return json_response({"slots": await run_in_threadpool(tlscfg.status), "local": s.tunnel.local, "hosts": hosts,
                          "status": tlscfg.read_status(data_dir), "pending": tlscfg.request_path(data_dir).exists()})


@endpoint(None)
async def system_winbox(request: Request, p: Principal, _t) -> Response:
    """WinBox through the controller (superadmin): settings and running sessions of all customers."""
    from .. import winbox

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    if request.method == "PUT":
        data = await _json(request)
        return json_response({"ok": True, "winbox": await run_in_threadpool(winbox.save_settings, st.db, data, p.user_id,
                                                                            client_ip(request))})
    cfg = await run_in_threadpool(winbox.load_settings, st.db)
    ses = await run_in_threadpool(winbox.list_sessions, st.db, None, None, 20)
    return json_response({"winbox": cfg, **ses})


@endpoint(None)
async def system_cmdcheck(request: Request, p: Principal, _t) -> Response:
    """Command check against the console dictionary (superadmin): block / warn / off."""
    from .. import cmdcheck

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    if request.method == "PUT":
        data = await _json(request)
        return json_response({"ok": True, **await run_in_threadpool(cmdcheck.save_settings, st.db, data, p.user_id,
                                                                     client_ip(request))})
    return json_response(await run_in_threadpool(cmdcheck.load_settings, st.db))


@endpoint(None)
async def system_netsvc(request: Request, p: Principal, _t) -> Response:
    """Time and DNS for managed devices (superadmin): controller NTP (where it gets time from), device DNS."""
    from .. import netsvc

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)
    s = st.settings
    if request.method == "PUT":
        data = await _json(request)
        new = await run_in_threadpool(netsvc.save, st.db, data, p.user_id, client_ip(request))
        await run_in_threadpool(netsvc.write_request, s.paths.data_dir, p.email)
        return json_response({"ok": True, "netsvc": new})
    cur = await run_in_threadpool(netsvc.load, st.db)
    return json_response({"netsvc": cur, "controller_ip": s.tunnel.controller_ip, "local": s.tunnel.local,
                          "allow": netsvc.allow_nets(s), "status": netsvc.read_status(s.paths.data_dir),
                          "pending": netsvc.request_path(s.paths.data_dir).exists()})


@endpoint(None)
async def snmp_templates(request: Request, p: Principal, _t) -> Response:
    """SNMP templates for foreign devices. Any logged-in user may read them (selection when adding a device), only a superadmin may change them.
    POST {vendor, model, match_oid?, ports, items: [{label, oid, unit, scale, min, max}]}."""
    from .. import snmptpl

    st = get_state(request)
    if request.method == "POST":
        if not p.superadmin:
            return _err(403, "jen superadmin")
        data = await _json(request)
        t = await run_in_threadpool(lambda: snmptpl.create(st.db, data, user_id=p.user_id, ip=client_ip(request)))
        return json_response({"ok": True, "template": t})
    return json_response({"templates": await run_in_threadpool(snmptpl.listing, st.db), "can_edit": p.superadmin})


@endpoint(None)
async def snmp_template(request: Request, p: Principal, _t) -> Response:
    """PUT = change a template (a content change bumps the version), DELETE = delete an unused template. Superadmin only."""
    from .. import snmptpl

    if not p.superadmin:
        return _err(403, "jen superadmin")
    st = get_state(request)
    try:
        tid = str(uuid.UUID(request.path_params["template_id"]))
    except ValueError:
        return _err(404, "šablona neexistuje")
    if request.method == "DELETE":
        await run_in_threadpool(lambda: snmptpl.delete(st.db, tid, user_id=p.user_id, ip=client_ip(request)))
        return json_response({"ok": True})
    data = await _json(request)
    t = await run_in_threadpool(lambda: snmptpl.update(st.db, tid, data, user_id=p.user_id, ip=client_ip(request)))
    return json_response({"ok": True, "template": t})


@endpoint(None)
async def system_status(request: Request, p: Principal, _t) -> Response:
    """Controller state for the superadmin: worker (heartbeat), queues, alerts, version."""
    from .. import heartbeat

    if not p.superadmin:
        return _err(404, "nenalezeno")
    st = get_state(request)

    def q():
        with operator_scope(st.db) as tx:
            states = {r["state"]: r["n"] for r in tx.fetchall(
                "SELECT state::text AS state, count(*) AS n FROM device GROUP BY state")}
            cmds = {r["status"]: r["n"] for r in tx.fetchall(
                """SELECT status::text AS status, count(*) AS n FROM device_command
                   WHERE status IN ('queued', 'sent') GROUP BY status""")}
            alerts_ = {r["severity"]: r["n"] for r in tx.fetchall(
                """SELECT severity::text AS severity, count(*) AS n FROM alert
                   WHERE resolved_at IS NULL GROUP BY severity""")}
            misc = tx.fetchone(
                """SELECT (SELECT count(*) FROM tenant) AS tenants,
                          (SELECT count(*) FROM upgrade_job WHERE status = 'running') AS upgrade_jobs,
                          (SELECT count(*) FROM ros_release) AS changelogs,
                          pg_database_size(current_database()) AS db_bytes""")
        return {"worker": heartbeat.read(st.settings.paths.data_dir), "devices": states, "commands": cmds,
                "alerts": alerts_, **misc, "version": _app_version()}

    return json_response(await run_in_threadpool(q))


def _app_version() -> str:
    try:
        return (Path(__file__).resolve().parents[2] / "VERSION").read_text().strip()
    except OSError:
        return "dev"


# --- tenanti a lokality -----------------------------------------------------------


@endpoint(None)
async def tenants(request: Request, p: Principal, _t) -> Response:
    st = get_state(request)
    if request.method == "POST":
        if not p.superadmin:
            return _err(403, "jen superadmin")
        data = await _json(request)
        row = await run_in_threadpool(services.create_tenant, st.db, st.settings,
                                      str(data.get("name", "")), p.user_id, client_ip(request))
        return json_response(row, 201)

    def q():
        with operator_scope(st.db) as tx:
            rows = tx.fetchall(
                """SELECT t.id, t.name, t.tunnel_block::text AS tunnel_block,
                          (SELECT count(*) FROM device d WHERE d.tenant_id = t.id AND d.state <> 'removed') AS devices
                   FROM tenant t ORDER BY t.name""")
        return [r for r in rows if p.superadmin or str(r["id"]) in p.tenant_roles]

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_auto_adopt(request: Request, p: Principal, tid: str) -> Response:
    """Automatic site adoption: {"enabled": true|false, "hours": 1–168, "serials": [..] | "A, B"} – only for a limited
    time and optionally only for listed serial numbers."""
    st = get_state(request)
    data = await _json(request)
    out = await run_in_threadpool(lambda: services.set_site_auto_adopt(
        st.db, tid, _uuid(request.path_params["site_id"]), data.get("enabled") is True, p.user_id, client_ip(request),
        hours=data.get("hours", 24), serials=data.get("serials")))
    return json_response({"ok": True, **out})


@endpoint(READ)
async def groups_view(request: Request, p: Principal, tid: str) -> Response:
    """Customer groups with members. POST {name, site_id?, color?, watch?, members?} creates a new one."""
    from .. import groups

    st = get_state(request)
    if request.method == "POST":
        if not p.can(tid, OPERATE):
            return _err(403, "nedostatečná oprávnění")
        d = await _json(request)
        site = _uuid(d["site_id"]) if d.get("site_id") else None
        return json_response(await run_in_threadpool(
            groups.create, st.db, tid, d.get("name"), site, d.get("color", "blue"), d.get("watch"), d.get("members"),
            p.user_id, client_ip(request)), 201)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return groups.listing(tx)

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def group_item(request: Request, p: Principal, tid: str) -> Response:
    """PUT {name?, color?, watch?} | DELETE."""
    from .. import groups

    st = get_state(request)
    gid = _uuid(request.path_params["group_id"])
    if request.method == "DELETE":
        await run_in_threadpool(groups.delete, st.db, tid, gid, p.user_id, client_ip(request))
        return json_response({"ok": True})
    return json_response(await run_in_threadpool(groups.update, st.db, tid, gid, await _json(request), p.user_id,
                                                 client_ip(request)))


@endpoint(OPERATE)
async def group_members(request: Request, p: Principal, tid: str) -> Response:
    """PUT {add: [{kind, ref}], remove: [{kind, ref}]}."""
    from .. import groups

    st = get_state(request)
    d = await _json(request)
    return json_response(await run_in_threadpool(groups.members, st.db, tid, _uuid(request.path_params["group_id"]),
                                                 d.get("add"), d.get("remove"), p.user_id, client_ip(request)))


@endpoint(READ)
async def site_flow_watch(request: Request, p: Principal, tid: str) -> Response:
    """Site traffic watch: switches and detection thresholds. PUT {key: value}."""
    from .. import flowwatch
    from ..services import audit

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    new = None
    if request.method == "PUT":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        new = flowwatch.clean(await _json(request))

    def q():
        with tenant_scope(st.db, tid) as tx:
            old = tx.fetchone("SELECT flow_watch FROM site WHERE id = %(s)s FOR UPDATE", {"s": sid})
            if not old:
                raise NotFound("lokalita neexistuje")
            cur = old["flow_watch"]
            if new is not None:
                tx.execute("UPDATE site SET flow_watch = %(v)s WHERE id = %(s)s", {"v": new, "s": sid})
                audit(tx, "site.flow_watch", tenant_id=tid, user_id=p.user_id, target=f"site:{sid}",
                      before=cur, after=new, ip=client_ip(request))
                cur = new
            return {"settings": flowwatch.settings(cur), "defaults": flowwatch.DEFAULTS,
                    "limits": {k: list(v) for k, v in flowwatch.LIMITS.items()}}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_flow_findings(request: Request, p: Principal, tid: str) -> Response:
    """Current Traffic watch detections (Firewall → Security): scanning, password guessing, group rules,
    unusual volume and busy ports. Read-only."""
    from .. import flowwatch, portstats

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            ports = [{"kind": r["kind"], "severity": r["severity"], "client": None, "text": r["text"], "at": None,
                      "device_id": r["device_id"], "port": r["port"]} for r in portstats.util_rows(tx, sid)]
            return {"findings": flowwatch.site_findings(tx, sid) + ports}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_incident_conf(request: Request, p: Principal, tid: str) -> Response:
    """Merging outages into incidents: on/off, waiting for correlation, consequences separately, reminder. PUT {key: value}."""
    from .. import incidents
    from ..services import audit

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    new = None
    if request.method == "PUT":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        new = incidents.clean(await _json(request))

    def q():
        with tenant_scope(st.db, tid) as tx:
            old = tx.fetchone("SELECT incident_conf FROM site WHERE id = %(s)s FOR UPDATE", {"s": sid})
            if not old:
                raise NotFound("lokalita neexistuje")
            cur = old["incident_conf"]
            if new is not None:
                tx.execute("UPDATE site SET incident_conf = %(v)s WHERE id = %(s)s", {"v": new, "s": sid})
                audit(tx, "site.incident_conf", tenant_id=tid, user_id=p.user_id, target=f"site:{sid}",
                      before=cur, after=new, ip=client_ip(request))
                cur = new
            return {"settings": incidents.settings(cur), "defaults": incidents.DEFAULTS,
                    "limits": {k: list(v) for k, v in incidents.LIMITS.items()}}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_flow_conf(request: Request, p: Principal, tid: str) -> Response:
    """Site traffic collection: retention, viewing audit, networks with a special mode. PUT {key: value}."""
    from .. import flow
    from ..services import audit

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    new = None
    if request.method == "PUT":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        new = flow.clean_conf(await _json(request))

    def q():
        with tenant_scope(st.db, tid) as tx:
            old = tx.fetchone("SELECT flow_conf FROM site WHERE id = %(s)s FOR UPDATE", {"s": sid})
            if not old:
                raise NotFound("lokalita neexistuje")
            cur = old["flow_conf"]
            if new is not None:
                tx.execute("UPDATE site SET flow_conf = %(v)s WHERE id = %(s)s", {"v": new, "s": sid})
                audit(tx, "site.flow_conf", tenant_id=tid, user_id=p.user_id, target=f"site:{sid}",
                      before=cur, after=new, ip=client_ip(request))
                cur = new
            return {"settings": flow.conf(cur, st.settings.flow.retention_days),
                    "limits": {k: list(v) for k, v in flow.CONF_LIMITS.items()}, "modes": list(flow.NET_MODES)}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_data(request: Request, p: Principal, tid: str) -> Response:
    """How much operational data the site has in the database (counts, oldest record)."""
    from .. import datacare

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            return {"types": datacare.overview(tx, sid), "max_days": datacare.MAX_DAYS}

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_data_purge(request: Request, p: Principal, tid: str) -> Response:
    """POST {type, older_than_days}: deletes records of the given kind older than the given number of days."""
    from .. import datacare

    st = get_state(request)
    d = await _json(request)
    return json_response(await run_in_threadpool(datacare.purge, st.db, tid, _uuid(request.path_params["site_id"]),
                                                 d.get("type"), d.get("older_than_days"), p.user_id, client_ip(request)))


@endpoint(READ)
async def site_polling(request: Request, p: Principal, tid: str) -> Response:
    """Site polling intervals and device load from polling. PUT {"traffic_s", "inventory_min"}."""
    from .. import polling

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "PUT":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        return json_response(await run_in_threadpool(polling.set_site, st.db, tid, sid, data.get("traffic_s"),
                                                     data.get("inventory_min"), p.user_id, client_ip(request)))

    def q():
        with tenant_scope(st.db, tid) as tx:
            return polling.site_view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def sites(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    if request.method == "POST":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        row = await run_in_threadpool(services.create_site, st.db, tid, str(data.get("name", "")),
                                      data.get("address"), p.user_id, client_ip(request))
        return json_response(row, 201)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                """SELECT s.id, s.name, s.address,
                          (s.auto_adopt AND s.auto_adopt_until > now()) AS auto_adopt, s.auto_adopt_until,
                          s.auto_adopt_serials,
                          (SELECT count(*) FROM device d WHERE d.site_id = s.id AND d.state <> 'removed') AS devices
                   FROM site s ORDER BY s.name""")

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def adoption_tokens(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    data = await _json(request)
    site_id = _uuid(data["site_id"]) if data.get("site_id") else None
    out = await run_in_threadpool(services.create_adoption_token, st.db, st.settings, tid, site_id,
                                  p.user_id, client_ip(request))
    return json_response({"token": out.token, "expires_at": out.expires_at, "command": out.command}, 201)


@endpoint(OPERATE)
async def adoption_rejections(request: Request, p: Principal, tid: str) -> Response:
    """Rejected reports since ?since= (the Add device dialog shows why a device did not appear)."""
    import datetime as dt

    st = get_state(request)
    try:
        since = dt.datetime.fromisoformat(request.query_params.get("since", "").replace("Z", "+00:00"))
    except ValueError as e:
        raise ServiceError("since: čas ISO 8601") from e
    if since.tzinfo is None:
        raise ServiceError("since: čas s časovou zónou")

    def q():
        with tenant_scope(st.db, tid) as tx:
            rows = tx.fetchall(
                """SELECT a.at, a.target, a.after, d.identity, d.model
                   FROM audit_log a LEFT JOIN device d ON d.id = (a.after->>'device_id')::uuid
                   WHERE a.action = 'device.register_rejected' AND a.at > %(s)s ORDER BY a.at DESC LIMIT 10""",
                {"s": since})
        return [{"at": r["at"], "serial": (r["target"] or "").removeprefix("serial:"),
                 "reason": (r["after"] or {}).get("reason"), "state": (r["after"] or {}).get("state"),
                 "device_id": (r["after"] or {}).get("device_id"), "identity": r["identity"], "model": r["model"]}
                for r in rows]

    return json_response(await run_in_threadpool(q))


# --- devices ----------------------------------------------------------------------

_DEVICE_COLS = """d.id, d.serial, d.identity, d.note, d.model, d.managed_at IS NOT NULL AS managed, d.adopt_flow,
                  (SELECT c.params->>'name' FROM device_command c WHERE c.device_id = d.id AND c.kind = 'set_identity'
                    AND c.status IN ('queued', 'sent') ORDER BY c.id DESC LIMIT 1) AS identity_pending, d.ros_version, d.role, d.state,
                  host(d.tunnel_ip) AS tunnel_ip, d.site_id, s.name AS site, d.concentrator,
                  d.last_checkin_at, d.last_status, d.approved_at, d.adopted_at, d.created_at,
                  (SELECT i.data->>'latest-version' FROM device_inventory i
                    WHERE i.device_id = d.id AND i.section = 'update') AS latest_version,
                  (SELECT i.data->>'channel' FROM device_inventory i
                    WHERE i.device_id = d.id AND i.section = 'update') AS update_channel,
                  (SELECT count(*) FROM device_inventory i,
                          jsonb_array_elements(CASE WHEN jsonb_typeof(i.data) = 'array' THEN i.data ELSE '[]' END) f
                    WHERE i.device_id = d.id AND i.section = 'hardening'
                      AND f->>'severity' IN ('critical', 'warning')) AS security_issues,
                  (SELECT i.data FROM device_inventory i WHERE i.device_id = d.id AND i.section = 'resource') AS resource,
                  (SELECT count(*) FROM client c WHERE c.device_id = d.id
                     AND c.last_seen > now() - interval '10 minutes') AS clients,
                  (SELECT count(*) FROM alert a WHERE a.device_id = d.id AND a.resolved_at IS NULL) AS alerts"""


@endpoint(READ)
async def devices(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            rows = tx.fetchall(
                f"""SELECT {_DEVICE_COLS} FROM device d LEFT JOIN site s ON s.id = d.site_id
                    WHERE d.state <> 'removed' ORDER BY d.state, s.name, d.serial""")
        for r in rows:
            r["warnings"] = [{"severity": i.severity, "text": i.text, "source": i.source}
                             for i in ros_versions.issues_for(r.get("ros_version") or "")]
            lv = r.get("latest_version")
            r["update_available"] = bool(lv) and ros_versions.parse(lv) > ros_versions.parse(r.get("ros_version") or "")
            # from the inventory only a few numbers for the overview columns (uptime, CPU, memory, temperature)
            res = r.pop("resource", None) or {}
            res = res if isinstance(res, dict) else {}
            r["uptime"] = res.get("uptime")
            r["uptime_s"] = health.uptime_seconds(res.get("uptime")) if res.get("uptime") else None
            r["cpu"] = int(res["cpu-load"]) if str(res.get("cpu-load", "")).isdigit() else None
            try:
                r["mem_pct"] = round(100 - 100 * int(res["free-memory"]) / int(res["total-memory"]))
            except (KeyError, TypeError, ValueError, ZeroDivisionError):
                r["mem_pct"] = None
            r["arch"] = res.get("architecture-name")
        return rows

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def approve(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    data = await _json(request)
    did = _uuid(request.path_params["device_id"])
    target = data.get("mode")
    errors = await run_in_threadpool(
        services.approve_device, st.db, st.settings, st.box, st.providers, tid, did,
        _uuid(data.get("site_id")), str(data.get("role", "unknown")), p.user_id, client_ip(request),
        data.get("identity") or None, str(target) if target else None,
        str(data["ap_group"]) if data.get("ap_group") else None, p.can(tid, MANAGE))
    return json_response({"ok": True, "concentrator_errors": errors})


@endpoint(OPERATE)
async def adopt_decide(request: Request, p: Principal, tid: str) -> Response:
    """Adoption of a device with its own configuration: {"action": "overwrite" | "monitor" | "retry"}."""
    from .. import adoptflow

    st = get_state(request)
    data = await _json(request)
    did = _uuid(request.path_params["device_id"])
    action = str(data.get("action") or "")
    if action in ("overwrite", "manage") and not p.can(tid, MANAGE):
        raise ServiceError("převzít / přepsat konfiguraci může jen správce tenanta")

    def run():
        with tenant_scope(st.db, tid) as tx:
            if action == "manage":
                # a monitored device → managed by the same chain as at adoption (from the inventory)
                d = tx.fetchone("SELECT state, managed_at FROM device WHERE id = %(d)s", {"d": did})
                if not d or d["state"] != "adopted" or d["managed_at"] is not None:
                    raise ServiceError("převzít jde jen sledované zařízení, které je online")
                target = str(data.get("target") or "")
                if target not in ("switch", "ap"):
                    raise ServiceError("role: switch nebo AP + switch")
                flow = adoptflow.start(tx, tid, did, target, None, p.user_id, True)
                audit(tx, "device.manage_start", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                      after={"target": target}, ip=client_ip(request))
            else:
                flow = adoptflow.decide(tx, tid, did, action, p.user_id, client_ip(request))
        if flow:
            adoptflow.step(st.db, st.settings, st.box, tid, did)
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchone("SELECT adopt_flow FROM device WHERE id = %(d)s", {"d": did})["adopt_flow"]

    return json_response({"ok": True, "adopt_flow": await run_in_threadpool(run)})


@endpoint(OPERATE)
async def device_identity(request: Request, p: Principal, tid: str) -> Response:
    """Renaming the device in RouterOS ({"name": "..."})."""
    st = get_state(request)
    data = await _json(request)
    did = _uuid(request.path_params["device_id"])
    out = await run_in_threadpool(services.set_identity, st.db, tid, did, data.get("name"), p.user_id,
                                  client_ip(request))
    if not out.get("unchanged"):
        # APs first (they get the old and the new CAPsMAN name), the device itself a little later
        for ap in out.get("aps") or []:
            services.kick(st.db, st.settings, st.box, tid, ap)
        services.kick(st.db, st.settings, st.box, tid, did, delay=8.0 if out.get("aps") else 0.0)
    return json_response(out)


@endpoint(OPERATE)
async def command(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    data = await _json(request)
    did = _uuid(request.path_params["device_id"])
    params = {k: str(data[k])[:40] for k in ("version", "port") if data.get(k)} or None
    cid = await run_in_threadpool(services.request_command, st.db, tid, did, str(data.get("kind", "")),
                                  p.user_id, client_ip(request), params)
    services.kick(st.db, st.settings, st.box, tid, did)  # deliver right away, not via the scheduler
    return json_response({"command_id": cid}, 201)


@endpoint(MANAGE)
async def forget(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    out = await run_in_threadpool(services.forget_device, st.db, tid, did, p.user_id, client_ip(request))
    return json_response(out)


@endpoint(MANAGE)
async def reprovision(request: Request, p: Principal, tid: str) -> Response:
    """Re-establish management after a restore from a backup or a reset (services.reprovision_device)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    out = await run_in_threadpool(services.reprovision_device, st.db, st.box, tid, did, p.user_id, client_ip(request))
    return json_response(out)


@endpoint(READ)
async def device_commands(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                """SELECT id, kind, status, attempts, created_at, sent_at, finished_at
                   FROM device_command WHERE device_id = %(d)s ORDER BY id DESC LIMIT 50""", {"d": did})

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def audit_log(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                """SELECT a.at, u.email AS user, a.action, a.target, a.after, host(a.source_ip) AS ip
                   FROM audit_log a LEFT JOIN app_user u ON u.id = a.user_id
                   WHERE a.tenant_id = %(t)s ORDER BY a.id DESC LIMIT 200""", {"t": tid})

    return json_response(await run_in_threadpool(q))


# --- static UI ---------------------------------------------------------------------


async def static(request: Request) -> Response:
    name = request.path_params.get("name", "index.html")
    path = (STATIC / name).resolve()
    if path.parent != STATIC or path.suffix not in _STATIC_TYPES or not path.is_file():
        return _err(404, "nenalezeno")
    return Response(path.read_bytes(), media_type=_STATIC_TYPES[path.suffix])


# --- translations ------------------------------------------------------------------------
# The source language of the interface is Czech. Dictionaries are in the package (mtcontroller/i18n/<code>.json)
# and custom / modified ones in <data_dir>/i18n/<code>.json (they take precedence, can add a new language too).

I18N_DIR = Path(__file__).resolve().parent.parent / "i18n"
_LANG_RE = re.compile(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$")


def _i18n_load(settings, code: str) -> dict | None:
    """Language dictionary: the packaged one, the custom one from `<data_dir>/i18n` over it; what the language lacks is filled in by English.
    None = the language does not exist."""
    from .. import translate

    return translate.load_dict(code, settings.paths.data_dir)


async def i18n_file(request: Request) -> Response:
    """Public (the login page already needs them): the list of languages and the language dictionary."""
    settings = get_state(request).settings
    name = request.path_params["name"]
    if name == "index.json":
        from .. import translate

        return json_response({"source": "cs", "languages": translate.languages(settings.paths.data_dir)})
    code = name[:-5] if name.endswith(".json") else ""
    if not _LANG_RE.match(code):
        return _err(404, "nenalezeno")
    d = _i18n_load(settings, code)
    return json_response(d) if d else _err(404, "nenalezeno")


def routes() -> list[Route]:
    t = "/api/admin/tenants/{tenant_id}"
    return [
        Route("/", static, methods=["GET"]),
        Route("/static/{name}", static, methods=["GET"]),
        Route("/i18n/{name}", i18n_file, methods=["GET"]),
        Route("/api/admin/login", login, methods=["POST"]),
        Route("/api/admin/logout", logout, methods=["POST"]),
        Route("/api/admin/me", me, methods=["GET"]),
        Route("/api/admin/me/password", my_password, methods=["POST"]),
        Route("/api/admin/system", system_status, methods=["GET"]),
        Route("/api/admin/snmp-templates", snmp_templates, methods=["GET", "POST"]),
        Route("/api/admin/snmp-templates/{template_id}", snmp_template, methods=["PUT", "DELETE"]),
        Route("/api/admin/system/backups", system_backups, methods=["GET", "POST"]),
        Route("/api/admin/system/backup-plan", system_backup_plan, methods=["PUT"]),
        Route("/api/admin/system/notify-targets", system_notify_targets, methods=["GET", "POST"]),
        Route("/api/admin/system/notify-targets/{target_id}", system_notify_target, methods=["PATCH", "DELETE"]),
        Route("/api/admin/system/notify-targets/{target_id}/{action:str}", system_notify_target, methods=["POST"]),
        Route("/api/admin/system/backup-targets", system_backup_targets, methods=["GET", "POST"]),
        Route("/api/admin/system/backup-targets/{target_id}", system_backup_target, methods=["PATCH", "DELETE"]),
        Route("/api/admin/system/backup-targets/{target_id}/{action:str}", system_backup_target, methods=["POST"]),
        Route("/api/admin/system/tls", system_tls, methods=["GET", "POST"]),
        Route("/api/admin/system/netsvc", system_netsvc, methods=["GET", "PUT"]),
        Route("/api/admin/system/winbox", system_winbox, methods=["GET", "PUT"]),
        Route("/api/admin/system/cmdcheck", system_cmdcheck, methods=["GET", "PUT"]),
        Route("/api/admin/system/backups/{name}", system_backup_download, methods=["GET"]),
        Route("/api/admin/users/{user_id}/reset-mfa", user_mfa_reset, methods=["POST"]),
        Route("/api/admin/users/{user_id}/ros-account", user_ros_account, methods=["GET", "PUT"]),
        Route("/api/admin/users/{user_id}/ros-account/reset", user_ros_account_reset, methods=["POST"]),
        Route("/api/admin/me/ros-accounts", my_ros_accounts, methods=["GET"]),
        Route("/api/admin/me/ros-accounts/reveal", my_ros_account_reveal, methods=["POST"]),
        Route("/api/admin/me/ros-accounts/password", my_ros_account_password, methods=["POST"]),
        Route("/api/admin/ros-accounts/settings", ros_account_settings, methods=["GET", "PUT"]),
        Route(t + "/users", tenant_users, methods=["GET", "POST"]),
        Route(t + "/users/{user_id}", tenant_user, methods=["PATCH", "DELETE"]),
        Route("/api/admin/mfa/setup", mfa_setup, methods=["POST"]),
        Route("/api/admin/mfa/verify", mfa_verify, methods=["POST"]),
        Route("/api/admin/tenants", tenants, methods=["GET", "POST"]),
        Route(t + "/sites", sites, methods=["GET", "POST"]),
        Route(t + "/sites/{site_id}/auto-adopt", site_auto_adopt, methods=["PUT"]),
        Route(t + "/sites/{site_id}/polling", site_polling, methods=["GET", "PUT"]),
        Route(t + "/sites/{site_id}/flow-watch", site_flow_watch, methods=["GET", "PUT"]),
        Route(t + "/sites/{site_id}/flow-findings", site_flow_findings, methods=["GET"]),
        Route(t + "/sites/{site_id}/incident-conf", site_incident_conf, methods=["GET", "PUT"]),
        Route(t + "/sites/{site_id}/flow-conf", site_flow_conf, methods=["GET", "PUT"]),
        Route(t + "/sites/{site_id}/data", site_data, methods=["GET"]),
        Route(t + "/sites/{site_id}/data/purge", site_data_purge, methods=["POST"]),
        Route(t + "/groups", groups_view, methods=["GET", "POST"]),
        Route(t + "/groups/{group_id}", group_item, methods=["PUT", "DELETE"]),
        Route(t + "/groups/{group_id}/members", group_members, methods=["PUT"]),
        Route(t + "/adoption-tokens", adoption_tokens, methods=["POST"]),
        Route(t + "/adoption-rejections", adoption_rejections, methods=["GET"]),
        Route(t + "/devices", devices, methods=["GET"]),
        Route(t + "/devices/{device_id}/adopt", adopt_decide, methods=["POST"]),
        Route(t + "/devices/{device_id}/approve", approve, methods=["POST"]),
        Route(t + "/devices/{device_id}/forget", forget, methods=["POST"]),
        Route(t + "/devices/{device_id}/reprovision", reprovision, methods=["POST"]),
        Route(t + "/devices/{device_id}/commands", command, methods=["POST"]),
        Route(t + "/devices/{device_id}/identity", device_identity, methods=["POST"]),
        Route(t + "/devices/{device_id}/commands", device_commands, methods=["GET"]),
        Route(t + "/audit", audit_log, methods=["GET"]),
    ]
