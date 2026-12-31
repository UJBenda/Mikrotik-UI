"""The safeguard of a change also watches what is behind the changed device.

Commit-confirm so far confirmed a change as soon as the changed device itself reported again. That says the device
reaches the controller – not that the switch behind it still does (16 Dec 2026: a change on core1 was confirmed while
core2 behind it was cut off). Now the confirmation waits for the devices below the changed one in the settled map
(`infra_state.parent`, the same tree the restart windows use):

- the devices below are noted when the change is delivered (`snapshot`) – the map may be rebuilt without a cut-off device;
- watched = devices below it that reported shortly before the change was sent (FRESH) and are not inside a restart
  window of their own (an update, a reboot);
- all of them reported again after the change was applied → `ok`, the change is confirmed;
- some have not yet and less than GRACE passed → `wait` (they report once a minute);
- GRACE passed and some are still silent → `hold`: the controller does not confirm, the device reverts the change by
  itself when its deadline runs out (commit-confirm, 5 minutes). The verdict is looked at again on every report of
  the changed device, so a late device still lets the change through.

What it does not see: clients (they do not report to the controller) and third-party devices.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

from . import restartwin
from .db import Tx
from .services import audit

FRESH = dt.timedelta(minutes=3)      # reported this shortly before the change = was online
GRACE = dt.timedelta(seconds=150)    # two missed one-minute reports and a reserve


def verdict(tx: Tx, device_id: Any, plan_id: int, now: dt.datetime | None = None) -> dict:
    """{"state": ok|wait|hold, "watched": n, "missing": [{"id", "name"}]} – read only."""
    p = tx.fetchone(
        """SELECT p.finished_at, p.guard, c.sent_at, d.site_id, now() AS now
           FROM config_plan p JOIN device d ON d.id = p.device_id LEFT JOIN device_command c ON c.id = p.command_id
           WHERE p.id = %(i)s AND p.device_id = %(d)s""", {"i": plan_id, "d": str(device_id)})
    if not p or not p["finished_at"] or not p["site_id"]:
        return {"state": "ok", "watched": 0, "missing": []}
    now = now or p["now"]
    noted = (p["guard"] or {}).get("below") if isinstance(p["guard"], dict) else None
    below = set(noted) if noted is not None else restartwin._below(tx, p["site_id"]).get(str(device_id), set())
    if not below:
        return {"state": "ok", "watched": 0, "missing": []}
    quiet = restartwin.quiet_devices(tx)
    since = (p["sent_at"] or p["finished_at"]) - FRESH
    watched, missing = 0, []
    # `offline` too: a device cut off by the change flips to it after 5 minutes, before the revert runs
    for r in tx.fetchall(
            """SELECT id, coalesce(identity, serial) AS name, last_checkin_at FROM device
               WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY identity, serial""", {"s": str(p["site_id"])}):
        if str(r["id"]) not in below or str(r["id"]) in quiet:
            continue
        if not r["last_checkin_at"] or r["last_checkin_at"] < since:
            continue                    # was not online before the change – says nothing about it
        watched += 1
        if r["last_checkin_at"] <= p["finished_at"]:
            missing.append({"id": str(r["id"]), "name": r["name"]})
    state = "ok" if not missing else "wait" if now < p["finished_at"] + GRACE else "hold"
    return {"state": state, "watched": watched, "missing": missing}


def snapshot(tx: Tx, device_id: Any, plan_id: int) -> None:
    """Notes the devices below the changed one at the moment the change is handed over."""
    d = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": str(device_id)})
    below = restartwin._below(tx, d["site_id"]).get(str(device_id), set()) if d and d["site_id"] else set()
    tx.execute("UPDATE config_plan SET guard = %(g)s WHERE id = %(i)s", {"g": {"below": sorted(below)}, "i": plan_id})


def check(tx: Tx, tenant_id: Any, device_id: Any, plan_id: int) -> str:
    """The verdict for confirming the plan now; stores it with the plan and writes the audit when it starts to hold."""
    v = verdict(tx, device_id, plan_id)
    if not v["watched"]:
        return v["state"]
    old = (tx.fetchone("SELECT guard FROM config_plan WHERE id = %(i)s", {"i": plan_id}) or {}).get("guard") or {}
    tx.execute("UPDATE config_plan SET guard = %(g)s WHERE id = %(i)s",
               {"g": dict(v, **({"below": old["below"]} if "below" in old else {}), at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")), "i": plan_id})
    if v["state"] == "hold" and old.get("state") != "hold":
        audit(tx, "plan.guard_hold", tenant_id=tenant_id, target=f"device:{device_id}",
              after={"plan_id": plan_id, "missing": [m["name"] for m in v["missing"]]})
    return v["state"]


def note(guard: Any) -> str:
    """Why the change was not confirmed, for texts shown to people ('' when the safeguard did not hold it)."""
    if not isinstance(guard, dict) or guard.get("state") != "hold":
        return ""
    names = [str(m.get("name")) for m in guard.get("missing") or [] if isinstance(m, dict)]
    return "po změně se přestala hlásit zařízení za ním: " + ", ".join(names[:5]) + (f" (+{len(names) - 5})" if len(names) > 5 else "")
