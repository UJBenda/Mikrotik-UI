"""Staged RouterOS update in a site (rolling upgrade).

Always only one device: the next one starts once the previous one is back online with the target version. Order
"from the edge": by topology (MNDP/LLDP neighbours) the devices farthest from the gateway first, the gateway last – a
restart never cuts the path to devices not yet updated. Without topology by role (AP, PtP, switches, gateway).
Manually: the technician chooses the devices and the order.
On an error or when a device does not return within STEP_TIMEOUT, the job stops and the rest of the site stays
unchanged.

Canary: after the update the first device is left running for `canary` minutes (state "soak"). When it drops out
during that time, reports another version or a critical alert opens on it, the job stops before the new version
reaches the rest of the site.

Every step goes through services.request_command(kind="upgrade"), i.e. with the same checks as a manual update
(version offered by the device, critical issues).
"""

from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from . import ros_versions, services
from .db import Database, operator_scope, tenant_scope
from .services import NotFound, ServiceError, audit

log = logging.getLogger("mtc.upgrades")

ROLE_ORDER = {"ap": 0, "ptp": 1, "unknown": 2, "switch": 3, "gateway": 4}
STEP_TIMEOUT = dt.timedelta(minutes=30)
CANARY_DEFAULT = 10   # minutes of watching the first device (API); 0 = no canary
CANARY_MAX = 120
CHECKIN_STALE = dt.timedelta(minutes=5)
BACKUP_TIMEOUT = dt.timedelta(minutes=10)   # configuration backup before updating the device


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def candidates(tx, site_id: Any) -> list[dict]:
    """Site devices with an available update, in update order."""
    rows = tx.fetchall(
        """SELECT d.id, d.identity, d.serial, d.role::text AS role, d.ros_version,
                  i.data->>'latest-version' AS latest, i.data->>'channel' AS channel
           FROM device d JOIN device_inventory i ON i.device_id = d.id AND i.section = 'update'
           WHERE d.site_id = %(s)s AND d.state = 'adopted' AND i.data->>'latest-version' IS NOT NULL""",
        {"s": str(site_id)})
    out = []
    for r in rows:
        if ros_versions.parse(r["latest"]) <= ros_versions.parse(r["ros_version"] or ""):
            continue
        if any(i.severity == "critical" for i in ros_versions.issues_for(r["latest"])):
            continue
        r["kind"] = "upgrade"
        out.append(r)
    # devices with current RouterOS but an older RouterBOOT (the firmware did not follow after an earlier update)
    have = {str(r["id"]) for r in out}
    for r in tx.fetchall(
            """SELECT d.id, d.identity, d.serial, d.role::text AS role, d.ros_version,
                      i.data->>'current-firmware' AS fw_from, i.data->>'upgrade-firmware' AS fw_to,
                      (SELECT m.data->>'routerboard' FROM device_inventory m
                        WHERE m.device_id = d.id AND m.section = 'device_mode') AS fw_dm
               FROM device d JOIN device_inventory i ON i.device_id = d.id AND i.section = 'routerboard'
               WHERE d.site_id = %(s)s AND d.state = 'adopted'""", {"s": str(site_id)}):
        # device-mode routerboard=no (default since 7.17) can block /system routerboard upgrade
        r["fw_blocked"] = str(r.pop("fw_dm") or "").lower() in ("false", "no")
        if r["fw_from"] and r["fw_to"] and r["fw_from"] != r["fw_to"] and str(r["id"]) not in have:
            r.update(kind="firmware", latest=(r["ros_version"] or "").split(" ")[0], channel=ros_versions.channel(r["ros_version"] or ""))
            out.append(r)
    depth = depths(tx, site_id)
    for r in out:
        r["depth"] = depth.get(str(r["id"]))
    # from the edge of the network: farthest from the gateway first, the gateway always last; without topology by role
    out.sort(key=lambda r: (r["role"] == "gateway", -(r["depth"] if r["depth"] is not None else -1),
                            ROLE_ORDER.get(r["role"], 2), r["identity"] or r["serial"]))
    return out


def depths(tx, site_id: Any) -> dict[str, int]:
    """Distance of the device from the site gateway (number of hops in the MNDP/LLDP neighbour graph).
    Root = the device with the gateway role; empty without a gateway (sorted by role then)."""
    from collections import deque

    from . import dhcpguard, inventory

    devs = tx.fetchall("""SELECT id, identity, role::text AS role FROM device WHERE site_id = %(s)s
                          AND state IN ('adopted', 'offline')""", {"s": str(site_id)})
    invs = {str(d["id"]): inventory.load(tx, d["id"], ["neighbors", "interfaces"]) for d in devs}
    adj = dhcpguard.site_graph(devs, invs)
    roots = [str(d["id"]) for d in devs if d["role"] == "gateway"]
    dist: dict[str, int] = {r: 0 for r in roots}
    q = deque(roots)
    while q:
        a = q.popleft()
        for b in adj.get(a, {}):
            if b not in dist:
                dist[b] = dist[a] + 1
                q.append(b)
    return dist


def start(db: Database, tenant_id: Any, site_id: Any, user_id: Any = None, ip: str | None = None,
          order: list[str] | None = None, canary: int = 0, backup: bool = True) -> dict:
    """order = manual selection and order (device ids); None = automatically from the edge of the network.
    canary = how many minutes to watch the first device before continuing (0 = continue right away).
    backup = download a configuration backup before every RouterOS update (for devices with backups enabled)."""
    try:
        canary = max(0, min(CANARY_MAX, int(canary or 0)))
    except (TypeError, ValueError):
        raise ServiceError("neplatná doba sledování prvního zařízení") from None
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        if tx.fetchone("SELECT 1 FROM upgrade_job WHERE site_id = %(s)s AND status = 'running'",
                       {"s": str(site_id)}):
            raise ServiceError("v lokalitě už postupná aktualizace běží")
        devs = candidates(tx, site_id)
        if order is not None:
            by_id = {str(d["id"]): d for d in devs}
            if not isinstance(order, list) or len(order) != len(set(map(str, order))):
                raise ServiceError("neplatné pořadí zařízení")
            unknown = [str(o) for o in order if str(o) not in by_id]
            if unknown:
                raise ServiceError("některé zařízení v pořadí nemá dostupnou aktualizaci nebo není online – obnov stránku")
            devs = [by_id[str(o)] for o in order]
        if not devs:
            raise ServiceError("v lokalitě není žádné online zařízení s dostupnou aktualizací")
        steps = [{"device_id": str(d["id"]), "label": d["identity"] or d["serial"], "role": d["role"],
                  "from": (d["ros_version"] or "").split(" ")[0], "version": d["latest"], "kind": d.get("kind", "upgrade"),
                  **({"fw": f"{d['fw_from']} → {d['fw_to']}", "fw_blocked": d.get("fw_blocked", False)}
                     if d.get("kind") == "firmware" else {}),
                  **({"backup": True} if backup and d.get("kind", "upgrade") == "upgrade" else {}),
                  "status": "pending", "command_id": None, "started_at": None, "message": None} for d in devs]
        if canary and len(steps) > 1:
            steps[0]["canary"] = canary
        job = tx.fetchone(
            """INSERT INTO upgrade_job (tenant_id, site_id, steps, created_by)
               VALUES (%(t)s, %(s)s, %(st)s, %(u)s) RETURNING id""",
            {"t": str(tenant_id), "s": str(site_id), "st": steps, "u": str(user_id) if user_id else None})
        audit(tx, "site.upgrade_start", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"job_id": job["id"], "devices": [(s["label"], s["version"]) for s in steps],
                     "order": "manual" if order is not None else "auto",
                     "canary_minutes": steps[0].get("canary", 0), "backup": bool(backup)}, ip=ip)
        return {"job_id": job["id"], "steps": steps}


def cancel(db: Database, tenant_id: Any, job_id: int, user_id: Any = None, ip: str | None = None) -> None:
    """Stops further steps; the device update currently running finishes."""
    with tenant_scope(db, tenant_id) as tx:
        n = tx.execute("""UPDATE upgrade_job SET status = 'cancelled', finished_at = now(),
                                 message = 'zrušeno uživatelem'
                          WHERE id = %(j)s AND status = 'running'""", {"j": job_id})
        if not n:
            raise NotFound("běžící úloha neexistuje")
        audit(tx, "site.upgrade_cancel", tenant_id=tenant_id, user_id=user_id, target=f"upgrade_job:{job_id}", ip=ip)


FW_MESSAGE = "RouterOS hotovo, aktualizuje se RouterBOOT (druhý restart)"
FW_SETTLE = dt.timedelta(seconds=75)
FW_VERIFY = dt.timedelta(minutes=15)      # how long after the restart to wait for an inventory with the new RouterBOOT
FW_MSG = {
    "failed": "RouterBOOT se neaktualizoval – zařízení příkaz odmítlo (v /log hledej „mtc“; často device-mode routerboard=no)",
    "unverified": "RouterBOOT po restartu neověřen (inventura se do 15 min nenačetla)",
}


def _firmware_state(tx, step: dict, dev: dict | None, started: dt.datetime, now: dt.datetime | None = None) -> str:
    """RouterBOOT update state of a step: "wait", "ok", "failed" (the command failed), "mismatch" (after the restart the
    device still has the old RouterBOOT) or "unverified". The `firmware` command confirms before the restart, so it
    waits for a check-in at least FW_SETTLE after the confirmation and then for a full inventory (RouterBOOT is in the
    slow sections)."""
    now = now or _now()
    if step.get("kind") == "firmware":
        fw = tx.fetchone("SELECT status::text AS status, finished_at FROM device_command WHERE id = %(c)s",
                         {"c": step["command_id"]})
    else:
        fw = tx.fetchone("""SELECT status::text AS status, finished_at FROM device_command
                            WHERE device_id = %(d)s AND kind = 'firmware' AND created_at >= %(t)s
                            ORDER BY id DESC LIMIT 1""", {"d": step["device_id"], "t": started})
    if not fw:
        return "ok"  # without a RouterBOARD (CHR) or RouterBOOT already current – no command was created
    if fw["status"] == "failed":
        return "failed"
    if fw["status"] != "done" or not fw["finished_at"]:
        return "wait"
    seen = dev["last_checkin_at"] if dev else None
    after = fw["finished_at"] + FW_SETTLE
    if not seen or seen < after:
        return "wait"
    # verification: an inventory read only after the restart must show current-firmware = upgrade-firmware
    tx.execute("""UPDATE device SET inventory_full_at = NULL
                  WHERE id = %(d)s AND inventory_full_at IS NOT NULL AND inventory_full_at < %(a)s""",
               {"d": step["device_id"], "a": after})
    r = tx.fetchone("""SELECT d.inventory_full_at, i.data->>'current-firmware' AS cur, i.data->>'upgrade-firmware' AS up
                       FROM device d LEFT JOIN device_inventory i ON i.device_id = d.id AND i.section = 'routerboard'
                       WHERE d.id = %(d)s""", {"d": step["device_id"]})
    if r and r["inventory_full_at"] and r["inventory_full_at"] >= after:
        if r["cur"] and r["up"] and r["cur"] != r["up"]:
            step["fw_now"] = f"{r['cur']} → {r['up']}"
            return "mismatch"
        return "ok"
    return "unverified" if now - after > FW_VERIFY else "wait"


def _fw_done(step: dict) -> dict:
    """End of a step by the RouterBOOT result: failed → "fw_failed" with a reason (the job continues), otherwise done."""
    res = step.get("fw_result")
    if res == "mismatch":
        return {"status": "fw_failed", "message": f"po restartu je RouterBOOT pořád {step.get('fw_now', '')} – zařízení "
                                                   "ho nepřijalo (v /log hledej „mtc“; často device-mode routerboard=no)"}
    if res == "failed":
        return {"status": "fw_failed", "message": FW_MSG["failed"]}
    return {"status": "done", "message": FW_MSG["unverified"] if res == "unverified" else None}


def _finish(tx, job: dict, steps: list[dict], status: str, message: str | None) -> None:
    tx.execute("""UPDATE upgrade_job SET steps = %(st)s, status = %(s)s, finished_at = now(), message = %(m)s
                  WHERE id = %(j)s""", {"st": steps, "s": status, "m": message, "j": job["id"]})
    audit(tx, f"site.upgrade_{status}", tenant_id=job["tenant_id"], target=f"upgrade_job:{job['id']}",
          after={"message": message})


def _ts(v: Any) -> dt.datetime | None:
    if not v:
        return None
    return v if isinstance(v, dt.datetime) else dt.datetime.fromisoformat(str(v))


def advance(db: Database, now: dt.datetime | None = None) -> int:
    """Worker step: advances all running jobs. Returns the number of changed jobs."""
    now = now or _now()
    with operator_scope(db) as tx:
        jobs = tx.fetchall("SELECT id, tenant_id, site_id, steps, created_by FROM upgrade_job WHERE status = 'running'")
    changed = 0
    for job in jobs:
        try:
            if _advance_one(db, job, now):
                changed += 1
        except Exception:
            log.exception("postupná aktualizace %s", job["id"])
    return changed


def _advance_one(db: Database, job: dict, now: dt.datetime) -> bool:
    steps: list[dict] = list(job["steps"])
    tid = job["tenant_id"]
    cur = next((s for s in steps if s["status"] in ("running", "soak", "backup")), None)
    with tenant_scope(db, tid) as tx:
        if cur and cur["status"] == "backup":
            # configuration backup before the update: wait until the worker downloads it (run_backups); no continuing without it
            dev = tx.fetchone("SELECT backup_at, backup_error, backup_retry_at FROM device WHERE id = %(d)s",
                              {"d": cur["device_id"]})
            req = _ts(cur.get("backup_req")) or now
            if dev and dev["backup_at"] and dev["backup_at"] >= req:
                cur.update(status="pending", backup_done=dev["backup_at"].isoformat(), message=None)
                tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
                return True
            failed = dev and dev["backup_error"] and dev["backup_retry_at"] and dev["backup_retry_at"] > req
            if not dev or failed or now - req > BACKUP_TIMEOUT:
                why = (dev or {}).get("backup_error") or f"do {int(BACKUP_TIMEOUT.total_seconds() // 60)} min se nestáhla"
                cur.update(status="failed", message=f"záloha konfigurace před aktualizací se nepovedla: {why}")
                _finish(tx, job, steps, "stopped", f"{cur['label']}: {cur['message']} – zařízení se neaktualizovalo")
                return True
            return False
        if cur and cur["status"] == "soak":
            # canary: after the update it must stay fine before continuing
            dev = tx.fetchone("SELECT state, ros_version, last_checkin_at FROM device WHERE id = %(d)s",
                              {"d": cur["device_id"]})
            bad = None
            if not dev or dev["state"] != "adopted":
                bad = f"po aktualizaci vypadlo ({dev['state'] if dev else 'odebráno'})"
            elif ros_versions.parse(dev["ros_version"] or "") != ros_versions.parse(cur["version"]):
                bad = f"po aktualizaci hlásí verzi {dev['ros_version']}"
            elif dev["last_checkin_at"] and now - dev["last_checkin_at"] > CHECKIN_STALE and \
                    now - (_ts(cur.get("soak_from")) or now) > CHECKIN_STALE:
                bad = "po aktualizaci se přestalo hlásit"
            else:
                al = tx.fetchone("""SELECT message FROM alert WHERE device_id = %(d)s AND resolved_at IS NULL
                                    AND severity = 'critical' AND opened_at >= %(t)s ORDER BY id LIMIT 1""",
                                 {"d": cur["device_id"], "t": _ts(cur["started_at"]) or now})
                if al:
                    bad = f"po aktualizaci kritický problém: {al['message']}"
            if bad:
                cur.update(status="failed", message=bad)
                _finish(tx, job, steps, "stopped", f"{cur['label']} (první zařízení): {bad} – zbytek lokality zůstal beze změny")
                return True
            if now < (_ts(cur.get("soak_until")) or now):
                return False
            cur.update(**_fw_done(cur))
        elif cur:
            cmd = tx.fetchone("SELECT status::text AS status, finished_at FROM device_command WHERE id = %(c)s",
                              {"c": cur["command_id"]})
            dev = tx.fetchone("SELECT state, ros_version, last_checkin_at FROM device WHERE id = %(d)s",
                              {"d": cur["device_id"]})
            started = _ts(cur["started_at"]) or now
            on_target = dev and ros_versions.parse(dev["ros_version"] or "") == ros_versions.parse(cur["version"])
            if cmd and cmd["status"] == "failed" and cur.get("kind") == "firmware":
                # RouterBOOT alone: the device keeps running the same RouterOS, the job continues with the next device
                cur.update(status="fw_failed", message=FW_MSG["failed"])
                tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
                return True
            if cmd and cmd["status"] == "failed":
                cur.update(status="failed", message="zařízení aktualizaci odmítlo (viz /log na zařízení)")
                _finish(tx, job, steps, "stopped", f"{cur['label']}: {cur['message']}")
                return True
            fw = _firmware_state(tx, cur, dev, started, now) if cmd and cmd["status"] == "done" and on_target else None
            if fw in ("failed", "mismatch", "unverified") and not cur.get("fw_result"):
                cur["fw_result"] = fw
            if fw == "wait" and now - started <= STEP_TIMEOUT:
                if cur.get("message") != FW_MESSAGE:
                    cur["message"] = FW_MESSAGE
                    tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
                return False
            if cmd and cmd["status"] == "done" and dev and dev["state"] == "adopted" and on_target:
                if cur.get("canary"):
                    until = now + dt.timedelta(minutes=int(cur["canary"]))
                    cur.update(status="soak", soak_from=now.isoformat(), soak_until=until.isoformat(),
                               message=f"sleduje se {cur['canary']} min, pak se pokračuje")
                    tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
                    return True
                cur.update(**_fw_done(cur))
            elif now - started > STEP_TIMEOUT:
                cur.update(status="failed", message=f"do {int(STEP_TIMEOUT.total_seconds() // 60)} min se "
                                                    "nevrátilo s novou verzí")
                _finish(tx, job, steps, "stopped", f"{cur['label']}: {cur['message']}")
                return True
            else:
                return False  # waiting
        nxt = next((s for s in steps if s["status"] == "pending"), None)
        if nxt is None:
            _finish(tx, job, steps, "done", None)
            return True
        dev = tx.fetchone("SELECT state, ros_version FROM device WHERE id = %(d)s", {"d": nxt["device_id"]})
        fw_only = nxt.get("kind") == "firmware"
        if not fw_only and dev and ros_versions.parse(dev["ros_version"] or "") >= ros_versions.parse(nxt["version"]):
            nxt.update(status="skipped", message="už má cílovou verzi")
            tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
            return True
        if not dev or dev["state"] != "adopted":
            nxt.update(status="failed", message=f"zařízení není online ({dev['state'] if dev else 'odebráno'})")
            _finish(tx, job, steps, "stopped", f"{nxt['label']}: {nxt['message']}")
            return True
        if nxt.get("backup") and not nxt.get("backup_done") and not fw_only:
            on = tx.fetchone("SELECT backup_enabled FROM device WHERE id = %(d)s", {"d": nxt["device_id"]})
            if on and on["backup_enabled"]:
                # a requested backup (backup_at NULL) goes in the worker right away; the step waits in the "backup" state
                tx.execute("""UPDATE device SET backup_at = NULL, backup_retry_at = NULL, backup_error = NULL
                              WHERE id = %(d)s""", {"d": nxt["device_id"]})
                nxt.update(status="backup", backup_req=now.isoformat(), message="stahuje se záloha konfigurace")
                tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
                return True
            nxt["backup_done"] = "off"   # device backups are turned off – nothing is downloaded, it is only shown
    # the command outside the transaction above – request_command opens its own (with the same checks as in the UI)
    try:
        if fw_only:
            cid = services.request_command(db, tid, nxt["device_id"], "firmware", job["created_by"], None)
        else:
            cid = services.request_command(db, tid, nxt["device_id"], "upgrade", job["created_by"], None,
                                           {"version": nxt["version"]})
    except ServiceError as e:
        nxt.update(status="failed", message=str(e))
        with tenant_scope(db, tid) as tx:
            _finish(tx, job, steps, "stopped", f"{nxt['label']}: {e}")
        return True
    nxt.update(status="running", command_id=cid, started_at=now.isoformat())
    with tenant_scope(db, tid) as tx:
        tx.execute("UPDATE upgrade_job SET steps = %(st)s WHERE id = %(j)s", {"st": steps, "j": job["id"]})
    return True


def jobs(tx, site_id: Any, limit: int = 5) -> list[dict]:
    return tx.fetchall(
        """SELECT j.id, j.status::text AS status, j.steps, j.created_at, j.finished_at, j.message, u.email AS created_by
           FROM upgrade_job j LEFT JOIN app_user u ON u.id = j.created_by
           WHERE j.site_id = %(s)s ORDER BY j.id DESC LIMIT %(l)s""", {"s": str(site_id), "l": limit})
