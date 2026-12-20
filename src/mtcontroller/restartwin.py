"""Restart windows: while the controller itself restarts a device (update, RouterBOOT, reboot, Wi-Fi package), what
follows from the restart is not news.

A window opens when the command is sent to the device and lasts a fixed time by its kind. It covers the device and
everything that hangs below it in the map (it loses the connection too). During a window

- `alerts.reconcile` does not open the alerts a restart causes (offline, tunnel, REST, port flapping) – a device that
  stays down gets its alert when the window ends;
- the timeline leaves out port events, map changes and map alerts of the covered devices (and the link drop on the
  parent's port towards the restarted device) and shows one event instead: "Update of X to 7.y – restart".

Nothing is stored: the windows are read from `device_command`.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from .db import Tx

MINUTES = {"upgrade": 20, "firmware": 10, "reboot": 8, "wifi_package": 15}   # after the command was sent
QUIET_ALERTS = ("offline", "tunnel_down", "rest_unreachable", "port_flapping")
LONGEST = max(MINUTES.values())


def _below(tx: Tx, site_id: Any = None) -> dict[str, set[str]]:
    """{device: every device below it in the settled map} and {device: (parent, port on the parent)}."""
    rows = tx.fetchall(
        """SELECT s.device_id, s.parent, s.parent_port FROM infra_state s JOIN device d ON d.id = s.device_id
           WHERE s.parent IS NOT NULL AND (%(s)s::uuid IS NULL OR d.site_id = %(s)s::uuid)""",
        {"s": str(site_id) if site_id else None})
    kids: dict[str, list[str]] = {}
    for r in rows:
        kids.setdefault(str(r["parent"]), []).append(str(r["device_id"]))
    out: dict[str, set[str]] = {}

    def walk(n: str, seen: set[str]) -> set[str]:
        for k in kids.get(n, []):
            if k not in seen:
                seen.add(k)
                walk(k, seen)
        return seen

    for n in kids:
        out[n] = walk(n, set())
    return out


def windows(tx: Tx, site_id: Any, since: dt.datetime, until: dt.datetime) -> list[dict]:
    """Windows that touch <since, until): {device_id, kind, version, user, start, end, covered: {device ids},
    parent: (parent id, port) of the restarted device}."""
    rows = tx.fetchall(
        """SELECT c.device_id, c.kind, c.params->>'version' AS version, c.sent_at, u.email,
                  s.parent, s.parent_port
           FROM device_command c JOIN device d ON d.id = c.device_id
           LEFT JOIN app_user u ON u.id = c.created_by LEFT JOIN infra_state s ON s.device_id = c.device_id
           WHERE d.site_id = %(s)s AND c.kind = ANY(string_to_array(%(k)s, ',')) AND c.sent_at IS NOT NULL
             AND c.status::text IN ('sent', 'done') AND c.sent_at < %(b)s AND c.sent_at >= %(a)s
           ORDER BY c.sent_at""",
        {"s": str(site_id), "k": ",".join(MINUTES), "a": since - dt.timedelta(minutes=LONGEST), "b": until})
    if not rows:
        return []
    below = _below(tx, site_id)
    out = []
    for r in rows:
        did = str(r["device_id"])
        end = r["sent_at"] + dt.timedelta(minutes=MINUTES[r["kind"]])
        if end <= since:
            continue
        out.append({"device_id": did, "kind": r["kind"], "version": r["version"], "user": r["email"],
                    "start": r["sent_at"], "end": end, "covered": {did} | below.get(did, set()),
                    "parent": (str(r["parent"]), r["parent_port"]) if r["parent"] else None})
    return out


def quiet_devices(tx: Tx) -> set[str]:
    """Devices inside a restart window right now (all sites) – the restarted ones and those below them."""
    rows = tx.fetchall(
        """SELECT c.device_id, c.kind, c.sent_at FROM device_command c
           WHERE c.kind = ANY(string_to_array(%(k)s, ',')) AND c.sent_at IS NOT NULL
             AND c.status::text IN ('sent', 'done') AND c.sent_at > now() - make_interval(mins => %(m)s)""",
        {"k": ",".join(MINUTES), "m": LONGEST})
    now = dt.datetime.now(dt.timezone.utc)
    hit = {str(r["device_id"]) for r in rows if r["sent_at"] + dt.timedelta(minutes=MINUTES[r["kind"]]) > now}
    if not hit:
        return set()
    below = _below(tx)
    out = set(hit)
    for d in hit:
        out |= below.get(d, set())
    return out


def hides(ws: list[dict], at: dt.datetime, device_id: Any, port: Any = None) -> dict | None:
    """The window that explains an event of the device at that time (or a link event on the parent's port towards the
    restarted device), else None."""
    did = str(device_id) if device_id else None
    for w in ws:
        if not w["start"] <= at < w["end"]:
            continue
        if did in w["covered"] or (w["parent"] and port and (did, port) == w["parent"]):
            return w
    return None
