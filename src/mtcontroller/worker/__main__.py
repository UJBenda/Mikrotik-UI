"""Worker: `python3 -m mtcontroller.worker` (systemd: mtc-worker.service).

Every 30 s:
- devices without a check-in > 5 min → offline,
- sent commands without confirmation > 10 min → back into the queue (max 3 attempts),
- devices in provisioning with a known certificate fingerprint → REST verification over the tunnel (with pinning)
  → adopted,
Every 10 min:
- reconciling accounts on the concentrators (create missing ones, disable removed ones),
- cleaning expired sessions.
"""

from __future__ import annotations

import logging
import uuid
import os
import signal
import threading
import time

from ..auth import purge_expired_sessions
from ..plans import finish_plan
from ..config import Settings, get_settings
from ..db import Database, get_db, operator_scope
from ..rosapi import RosApi, RosApiError
from ..routeros import API_USER
from ..security import SecretBox, get_box
from ..services import audit, get_secret, sstp_username
from ..tunnel import TunnelAccount, TunnelProvider, build_providers

log = logging.getLogger("mtc.worker")

TICK = 30
FAST_EVERY = 5  # s – quick inventory after a configuration change
RELEASES_EVERY = 24 * 3600  # changelogy RouterOS (download.mikrotik.com)
RECONCILE_EVERY = 600
OFFLINE_AFTER_MIN = 5
RESEND_AFTER_MIN = 10
MAX_ATTEMPTS = 3


def _close(api) -> None:
    close = getattr(api, "close", None)
    if close:
        close()


def mark_offline(db: Database) -> int:
    with operator_scope(db) as tx:
        rows = tx.fetchall(
            f"""UPDATE device SET state = 'offline'
                WHERE state = 'adopted' AND last_checkin_at < now() - interval '{OFFLINE_AFTER_MIN} minutes'
                RETURNING id, tenant_id""")
        for r in rows:
            audit(tx, "device.offline", tenant_id=r["tenant_id"], target=f"device:{r['id']}")
        return len(rows)


def requeue_stale(db: Database) -> int:
    """Commands without an answer are sent again. Except a change with a revert: the device may have applied it and be
    reverting it right now – sending it again would cut it off again (and a takeover would back up the new state)."""
    once = """kind = 'apply_plan' AND EXISTS (SELECT 1 FROM config_plan p WHERE p.command_id = device_command.id
                                               AND (p.revert_script IS NOT NULL OR p.module = 'takeover'))"""
    with operator_scope(db) as tx:
        n = tx.execute(
            f"""UPDATE device_command SET status = 'queued'
                WHERE status = 'sent' AND sent_at < now() - interval '{RESEND_AFTER_MIN} minutes'
                  AND attempts < {MAX_ATTEMPTS} AND NOT ({once})""")
        failed = tx.fetchall(
            f"""UPDATE device_command SET status = 'failed', finished_at = now(), result = 'bez potvrzení'
                WHERE status = 'sent' AND sent_at < now() - interval '{RESEND_AFTER_MIN} minutes'
                  AND (attempts >= {MAX_ATTEMPTS} OR ({once}))
                RETURNING id, kind""")
        for f in failed:
            if f["kind"] == "apply_plan":
                finish_plan(tx, f["id"], False)
        return n + len(failed)


def verify_provisioning(db: Database, box: SecretBox, timeout: float = 8.0) -> int:
    """Device in provisioning: verify that REST over the tunnel answers with the pinned certificate and the service
    account. Only then is the device adopted."""
    with operator_scope(db) as tx:
        devs = tx.fetchall(
            """SELECT id, tenant_id, serial, host(tunnel_ip) AS ip, api_cert_fingerprint AS fp
               FROM device WHERE state = 'provisioning' AND tunnel_ip IS NOT NULL
                 AND api_cert_fingerprint IS NOT NULL""")
        creds = {str(d["id"]): get_secret(tx, box, d["id"], "api_password") for d in devs}
    done = 0
    for d in devs:
        api = RosApi(f"https://{d['ip']}", API_USER, creds[str(d["id"])] or "", d["fp"], timeout=timeout)
        try:
            ident = api.get("/system/identity")
            res = api.get("/system/resource")
        except RosApiError as e:
            log.info("device %s does not answer through the tunnel yet: %s", d["serial"], e)
            continue
        finally:
            _close(api)
        with operator_scope(db) as tx:
            tx.execute(
                """UPDATE device SET state = 'adopted', adopted_at = now(), identity = %(i)s,
                       model = coalesce(nullif(%(m)s, ''), model)
                   WHERE id = %(d)s AND state = 'provisioning'""",
                {"i": str((ident or {}).get("name", ""))[:200], "m": str((res or {}).get("board-name", ""))[:100],
                 "d": str(d["id"])})
            audit(tx, "device.adopted", tenant_id=d["tenant_id"], target=f"device:{d['id']}",
                  after={"identity": (ident or {}).get("name"), "tunnel_ip": d["ip"]})
        log.info("device %s adopted (%s)", d["serial"], d["ip"])
        done += 1
    return done


INVENTORY_EVERY_MIN = 5
SLOW_EVERY_MIN = 60   # full inventory (including the inventory.SLOW sections); must match inventory.SLOW_EVERY_MIN
BACKUP_EVERY_HOURS = 24
POOL_SIZE = 8
BACKUPS_PER_TICK = 4


def _due(db: Database, box: SecretBox, where: str, limit: int) -> list[tuple[dict, object]]:
    """Devices to serve + their REST client (passwords are decrypted in one transaction)."""
    from ..services import device_api

    with operator_scope(db) as tx:
        devs = tx.fetchall(
            f"""SELECT id, tenant_id, serial, host(tunnel_ip) AS tunnel_ip, api_cert_fingerprint AS fp,
                       (inventory_at IS NULL OR inventory_full_at IS NULL
                        OR inventory_full_at < now() - interval '{SLOW_EVERY_MIN} minutes') AS full_inventory
                FROM device WHERE state = 'adopted' AND tunnel_ip IS NOT NULL
                  AND api_cert_fingerprint IS NOT NULL AND ({where})
                ORDER BY id LIMIT {int(limit)}""")
        return [(d, device_api(tx, box, d)) for d in devs]


def poll_traffic(db: Database, box: SecretBox, limit: int = 200) -> int:
    """Separate port traffic reading where the site has a shorter traffic interval than the inventory (polling.py).
    One light query for interface counters; a busy or slow device drops itself out of the more frequent reading."""
    from concurrent.futures import ThreadPoolExecutor

    from .. import polling

    due = _due(db, box, polling.DUE, limit)

    def one(item) -> bool:
        d, api = item
        try:
            t0 = time.monotonic()
            rows = api.request("GET", "/interface", params={".proplist": polling.TRAFFIC_PROPLIST})
            why = polling.store_traffic(db, d["tenant_id"], d["id"], rows, round((time.monotonic() - t0) * 1000))
            if why:
                log.info("traffic polling %s slowed down: %s", d["serial"], why)
            return True
        except Exception as e:
            log.info("traffic polling %s failed: %s", d["serial"], e)
            try:
                polling.store_traffic_error(db, d["tenant_id"], d["id"])
            except Exception:
                log.exception("writing the traffic polling error failed")
            return False

    if not due:
        return 0
    with ThreadPoolExecutor(max_workers=POOL_SIZE) as pool:
        return sum(pool.map(one, due))


def poll_dns_names(db: Database, box: SecretBox, limit: int = 50) -> int:
    """Traffic destination names: DNS cache of gateways with traffic collection on (flow.names_from_cache) → table dns_seen."""
    from concurrent.futures import ThreadPoolExecutor

    from .. import flow

    due = _due(db, box, flow.DNS_DUE, limit)

    def one(item) -> bool:
        d, api = item
        names: dict[str, str] = {}
        ok = True
        try:
            names = flow.names_from_cache(api.request("GET", "/ip/dns/cache/all", params={".proplist": "name,type,data"}))
        except Exception as e:
            ok = False
            log.info("reading DNS cache %s failed: %s", d["serial"], e)
        try:
            site = None
            with operator_scope(db) as tx:
                r = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": str(d["id"])})
                site = r["site_id"] if r else None
            flow.store_names(db, d["tenant_id"], site, d["id"], names)   # even after an error: the next attempt only after the interval
        except Exception:
            log.exception("writing names from the DNS cache failed")
            return False
        return ok

    if not due:
        return 0
    with ThreadPoolExecutor(max_workers=POOL_SIZE) as pool:
        return sum(pool.map(one, due))


def poll_inventory(db: Database, box: SecretBox, limit: int = 200, urgent: bool = False, settings=None) -> int:
    """urgent = only devices whose configuration just changed (inventory_at NULL after the ack)."""
    from concurrent.futures import ThreadPoolExecutor

    from .. import inventory, polling

    # the inventory interval is a site setting (default INVENTORY_EVERY_MIN); devices without a site use the default
    where = ("inventory_at IS NULL" if urgent else
             f"""inventory_at IS NULL OR inventory_at < now() - make_interval(mins => coalesce(
                     (SELECT s.poll_inventory_min FROM site s WHERE s.id = device.site_id), {INVENTORY_EVERY_MIN}))""")
    due = _due(db, box, where, limit)

    def one(item) -> bool:
        d, api = item
        try:
            # a full inventory once an hour and right after a configuration change (inventory_at NULL); otherwise only fast sections
            full = bool(d["full_inventory"])
            t0 = time.monotonic()
            data, errors = inventory.collect(api, full=full)
            took = round((time.monotonic() - t0) * 1000)
            if settings is not None:
                from .. import pkgmirror

                pkgmirror.fill_update(db, settings, d["id"], data)  # isolated: the available version from the controller
            inventory.store(db, d["tenant_id"], d["id"], data, errors, full=full)
            if not full:                                 # duration of an ordinary inventory; the hourly full one would distort the picture
                polling.note_inventory(db, d["tenant_id"], d["id"], took)
            return True
        except Exception as e:  # device unreachable, pin does not match etc.
            log.info("inventory %s failed: %s", d["serial"], e)
            from ..rosapi import RosApiError

            text = str(e)
            if isinstance(e, RosApiError) and e.status is None:
                text = f"REST přes tunel neodpovídá ({d['tunnel_ip']}:443): {e}"
            try:
                inventory.store_error(db, d["tenant_id"], d["id"], text)
            except Exception:
                log.exception("writing the inventory error failed")
            return False

    if not due:
        return 0
    with ThreadPoolExecutor(max_workers=POOL_SIZE) as pool:
        return sum(pool.map(one, due))


def run_backups(db: Database, box: SecretBox, limit: int = BACKUPS_PER_TICK, keep_default: int = 14) -> int:
    """Device configuration backups by the customer rules (devbackup): only selected devices, interval or the controller
    schedule deadline, version retention. A requested backup (backup_at NULL) goes at once."""
    from .. import backup, devbackup

    cuts, pols = devbackup.cutoffs(db, keep_default)
    if cuts:
        vals = ", ".join(f"('{uuid.UUID(t)}'::uuid, '{c.isoformat()}'::timestamptz)" for t, c in cuts.items())
        cut = f"coalesce((SELECT c.cut FROM (VALUES {vals}) c(t, cut) WHERE c.t = device.tenant_id), now() - interval '{BACKUP_EVERY_HOURS} hours')"
    else:
        cut = f"now() - interval '{BACKUP_EVERY_HOURS} hours'"
    due = _due(db, box, f"backup_enabled AND (backup_retry_at IS NULL OR backup_retry_at < now()) "
                        f"AND (backup_at IS NULL OR backup_at < {cut})", limit)
    done = 0
    for d, api in due:
        api.timeout = 30.0
        pol = pols.get(str(d["tenant_id"])) or devbackup.DEFAULT
        try:
            try:
                text = backup.fetch_export(api)
            finally:
                _close(api)
            backup.store(db, box, d["tenant_id"], d["id"], text, only_changes=pol["only_changes"], policy=pol)
            done += 1
        except Exception as e:
            log.warning("backup %s failed: %s", d["serial"], e)
            # retry only in an hour, not on every tick; show the error in the backup overview
            with operator_scope(db) as tx:
                tx.execute("""UPDATE device SET backup_error = %(e)s, backup_retry_at = now() + interval '1 hour'
                              WHERE id = %(d)s""", {"d": str(d["id"]), "e": str(e)[:300]})
    return done


UPDATE_CHECK_HOURS = 24


def check_updates(db: Database, box: SecretBox, limit: int = 20) -> int:
    """Lets the device find the available version in its channel (the device asks upgrade.mikrotik.com itself).
    The result comes with the next inventory."""
    due = _due(db, box, f"update_checked_at IS NULL OR update_checked_at < now() - interval '{UPDATE_CHECK_HOURS} hours'",
               limit)
    n = 0
    for d, api in due:
        api.timeout = 45.0
        try:
            api.post("/system/package/update/check-for-updates", {})
            n += 1
        except Exception as e:
            log.info("update check %s failed: %s", d["serial"], e)
        finally:
            _close(api)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET update_checked_at = now(), inventory_at = NULL WHERE id = %(d)s",
                       {"d": str(d["id"])})
    return n


def reconcile_tunnels(db: Database, box: SecretBox, providers: list[TunnelProvider]) -> None:
    if not providers:
        return
    with operator_scope(db) as tx:
        active = tx.fetchall(
            """SELECT id, tenant_id, site_id, serial, host(tunnel_ip) AS ip FROM device
               WHERE state IN ('provisioning', 'adopted', 'offline') AND tunnel_ip IS NOT NULL""")
        removed = [r["serial"] for r in tx.fetchall("SELECT serial FROM device WHERE state = 'removed'")]
        accounts = [TunnelAccount(sstp_username(d["serial"]), get_secret(tx, box, d["id"], "sstp_password") or "",
                                  d["ip"], f"{d['tenant_id']}/{d['site_id']}") for d in active]
    for p in providers:
        try:
            for a in accounts:
                if a.password:
                    p.ensure_account(a)
            for serial in removed:
                p.disable_account(sstp_username(serial))
        except Exception as e:
            log.warning("concentrator reconcile %s failed: %s", p.name, e)


def run(settings: Settings, db: Database, box: SecretBox, providers: list[TunnelProvider],
        stop: threading.Event) -> None:
    from .. import winbox
    from .. import (autoupdate, adoptflow, alerts, baseline, extdev, wlink, wanprobe, timemachine, clients, cloudbackup, heartbeat, incidents, inventory, notify, releases, rogue, routes,
                    pkgmirror, planverify, rosaccounts, sysalerts, takeover, upgrades, vpnwatch)

    # -inf: monotonic() counts from system boot, 0.0 would delay the first run after a fresh boot
    last_reconcile = last_rollup = last_releases = float("-inf")
    steps: dict[str, dict] = {}
    tick, started = 0, time.time()
    log.info("worker running (%d concentrators)", len(providers))
    while not stop.is_set():
        # each step separately: an error of one (e.g. an unreachable concentrator) must not stop the others
        for name, step in (("offline", lambda: mark_offline(db)),
                           ("requeue", lambda: requeue_stale(db)),
                           ("verify", lambda: verify_provisioning(db, box)),
                           ("inventory", lambda: poll_inventory(db, box, settings=settings)),
                           ("traffic", lambda: poll_traffic(db, box)),
                           ("dns-names", lambda: poll_dns_names(db, box)),
                           ("backup", lambda: run_backups(db, box, keep_default=settings.backup.keep)),
                           ("updates", lambda: check_updates(db, box)),
                           ("autoupdate", lambda: autoupdate.run(db)),
                           ("upgrades", lambda: upgrades.advance(db)),
                           ("plan-verify", lambda: planverify.run(db)),
                           ("adopt", lambda: adoptflow.run_all(db, settings, box)),
                           ("pkgmirror", lambda: pkgmirror.run(db, settings)),
                           ("wifitable", lambda: takeover.sync_all_wifi_tables(db, settings)),
                           ("baseline", lambda: baseline.sample(db)),
                           ("links", lambda: wlink.sample(db, box)),
                           ("extdev", lambda: extdev.poll(db, box)),
                           ("winbox", lambda: winbox.reap(db, box)),
                           ("wanprobe", lambda: wanprobe.sample(db, box)),
                           ("snapshots", lambda: timemachine.snapshot(db)),
                           ("rogue", lambda: rogue.nightly(db, box)),
                           ("vpn", lambda: vpnwatch.tick(db, settings, box)),
                           ("accounts", lambda: rosaccounts.sync(db, box)),
                           ("alerts", lambda: alerts.reconcile(db)),
                           ("incidents", lambda: incidents.reconcile(db)),
                           ("notify", lambda: notify.deliver(db, settings, box=box)),
                           ("cloudbackup", lambda: cloudbackup.sync(db, box, settings.backup.dir)),
                           ("sysalerts", lambda: len(sysalerts.reconcile(db, settings, box=box))),
                           ("routes", lambda: settings.tunnel.manage_routes and routes.sync(settings, providers))):
            t0 = time.monotonic()
            try:
                res = step()
                steps[name] = {"ms": round((time.monotonic() - t0) * 1000), "result": res if isinstance(res, (int, bool)) else None,
                               "error": None}
            except Exception as e:
                log.exception("step %s failed", name)
                steps[name] = {"ms": round((time.monotonic() - t0) * 1000), "result": None,
                               "error": f"{type(e).__name__}: {e}"[:300], "error_at": time.time()}
        tick += 1
        try:
            heartbeat.write(settings.paths.data_dir, {
                "at_epoch": time.time(), "started_epoch": started, "tick": tick, "pid": os.getpid(),
                "concentrators": [p.name for p in providers], "manage_routes": settings.tunnel.manage_routes,
                "steps": steps})
        except OSError as e:
            log.warning("cannot write the worker state: %s", e)
        now = time.monotonic()
        if now - last_rollup > 300:
            try:
                inventory.rollup(db)
                last_rollup = now
            except Exception:
                log.exception("metrics aggregation failed")
            try:
                clients.record(db)
            except Exception:
                log.exception("client history failed")
        if now - last_releases > RELEASES_EVERY:
            last_releases = now
            try:
                n = releases.sync(db)
                if n:
                    log.info("downloaded %d RouterOS changelogs", n)
            except Exception:
                log.exception("downloading changelogs failed")
        if now - last_reconcile > RECONCILE_EVERY:
            try:
                reconcile_tunnels(db, box, providers)
                with operator_scope(db) as tx:
                    purge_expired_sessions(tx)
                inventory.retention(db)
                clients.purge(db)
            except Exception:
                log.exception("maintenance failed")
            last_reconcile = now
        # between rounds every few seconds load devices after a change – the UI sees the result at once
        for _ in range(TICK // FAST_EVERY):
            if stop.wait(FAST_EVERY):
                break
            try:
                poll_inventory(db, box, limit=20, urgent=True, settings=settings)
            except Exception:
                log.exception("quick inventory failed")
            try:
                poll_traffic(db, box)
            except Exception:
                log.exception("traffic polling failed")
    log.info("worker stopped")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    s = get_settings()
    from .. import regional
    regional.apply(s)
    run(s, get_db(), get_box(), build_providers(s), stop)


if __name__ == "__main__":
    main()
