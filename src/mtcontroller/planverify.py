"""Check in the configuration after a change: the device confirmed, but did it really take effect?

When a plan is created, `verify` is stored with it – what changed and with which parameters (port + desired state,
lease…). After applying (and confirmation for safe changes) the controller forces a full inventory and computes the
plan again from the same desired state against the new configuration. No change left → `ok`; changes remain →
`failed` with a list of what did not take effect (alert `change_not_applied`); no inventory within
VERIFY_TIMEOUT → `unverified`.
Modules without `verify` (takeover, Wi-Fi, tables…) are not verified this way – they have their own checks.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from . import inventory
from .db import Database, operator_scope, tenant_scope
from .services import audit

log = logging.getLogger("mtc.planverify")
SETTLE = dt.timedelta(seconds=60)            # the inventory must be read at least this long after applying
VERIFY_TIMEOUT = dt.timedelta(minutes=30)    # then we stop waiting and the result is "unverified"


def spec_port(port: str, desired: dict, uplinks: set[str] | None) -> dict:
    return {"k": "port", "port": port, "desired": desired, "uplinks": sorted(uplinks or [])}


def spec_ports(items: dict[str, dict], uplinks: set[str] | None) -> dict:
    return {"k": "ports", "items": items, "uplinks": sorted(uplinks or [])}


def spec_lease(server: str, mac: str, desired: dict) -> dict:
    return {"k": "lease", "server": server, "mac": mac, "desired": desired}


def spec_network(server: str, desired: dict) -> dict:
    return {"k": "network", "server": server, "desired": desired}


def spec_ntp(desired: Any) -> dict:
    return {"k": "ntp", "client_servers": list(desired.client_servers), "server_enabled": desired.server_enabled,
            "timezone": desired.timezone}


def spec_hardening(codes: list[str]) -> dict:
    return {"k": "hardening", "codes": list(codes)}


def remaining(spec: dict, inv: dict) -> list[Any]:
    """Changes the plan would make now from the same desired state. An empty list = everything took effect."""
    k = spec.get("k")
    try:
        if k == "port":
            from . import portcfg

            return portcfg.plan(inv, spec["port"], spec["desired"], set(spec.get("uplinks") or []))["changes"]
        if k == "ports":
            from . import portcfg

            return portcfg.plan_many(inv, spec["items"], set(spec.get("uplinks") or []))["changes"]
        if k == "lease":
            from . import leases

            return leases.plan(inv, spec["server"], spec["mac"], spec["desired"])["changes"]
        if k == "network":
            from . import leases

            return leases.network_plan(inv, spec["server"], spec["desired"])["changes"]
        if k == "ntp":
            from . import ntp

            return ntp.changes(ntp.Desired(spec["client_servers"], spec["server_enabled"], spec["timezone"]), inv)
        if k == "hardening":
            present = {f.get("code") for f in inv.get("hardening") or [] if isinstance(f, dict)}
            return [{"field": c, "before": "nález trvá", "after": "opraveno"} for c in spec["codes"] if c in present]
    except Exception as e:  # noqa: BLE001 – the plan cannot be computed from the changed configuration (the port disappeared…)
        return [{"field": "kontrola", "before": None, "after": f"plán nejde znovu spočítat: {e}"}]
    return []


def run(db: Database, now: dt.datetime | None = None) -> int:
    """Worker step: verifies applied plans that already have a fresh inventory. Returns the number evaluated."""
    now = now or dt.datetime.now(dt.timezone.utc)
    with operator_scope(db) as tx:
        rows = tx.fetchall(
            """SELECT p.id, p.tenant_id, p.device_id, p.module, p.summary, p.verify,
                      coalesce(p.confirmed_at, p.finished_at) AS done_at, d.inventory_full_at
               FROM config_plan p JOIN device d ON d.id = p.device_id
               WHERE p.verify_status = 'pending' AND p.status = 'applied' ORDER BY p.id LIMIT 50""")
    n = 0
    for r in rows:
        after = (r["done_at"] or now) + SETTLE
        with tenant_scope(db, r["tenant_id"]) as tx:
            if not r["inventory_full_at"] or r["inventory_full_at"] < after:
                if now - after > VERIFY_TIMEOUT:
                    tx.execute("""UPDATE config_plan SET verify_status = 'unverified', verify_at = now()
                                  WHERE id = %(i)s AND verify_status = 'pending'""", {"i": r["id"]})
                    n += 1
                elif now >= after:
                    # a full inventory at the very next pass (slow sections are otherwise read once an hour)
                    tx.execute("""UPDATE device SET inventory_full_at = NULL WHERE id = %(d)s
                                  AND inventory_full_at IS NOT NULL AND inventory_full_at < %(a)s""",
                               {"d": r["device_id"], "a": after})
                continue
            left = remaining(r["verify"] or {}, inventory.load(tx, r["device_id"]))
            ok = not left
            tx.execute("""UPDATE config_plan SET verify_status = %(s)s, verify_at = now(), verify_detail = %(det)s
                          WHERE id = %(i)s AND verify_status = 'pending'""",
                       {"s": "ok" if ok else "failed", "det": None if ok else {"changes": left[:20]}, "i": r["id"]})
            audit(tx, "plan.verified" if ok else "plan.verify_failed", tenant_id=r["tenant_id"],
                  target=f"device:{r['device_id']}", after={"plan_id": r["id"], "module": r["module"],
                                                            **({} if ok else {"left": len(left)})})
            if not ok:
                log.warning("plan %s (%s) is not reflected in the configuration: %s", r["id"], r["module"], left[:3])
            n += 1
    return n

