"""Site timeline: everything that happened on one axis – for finding the cause of a problem.

Composes events the controller already collects (nothing new is stored):

- `alert`   – an alert started / ended (severity by the alert),
- `port`    – a port change (link, speed, PoE, neighbour, loop…) from `port_event`,
- `client`  – a client connected / disconnected (`client_session`),
- `wifi`    – roaming and failed Wi-Fi association (`wifi_event`, from device syslog),
- `change`  – a configuration change by the controller (`config_plan`: done, failed, reverted),
- `audit`   – a human action (audit: restart, update, adoption, site settings…),
- `topo`    – the map changed: a device or a foreign link appeared, disappeared or is connected elsewhere (consecutive
              `infra_snapshot` rows), and alerts that concern the map (device / link down, loop, STP, unmanaged switch);
              kind `restart` = a restart ordered from the controller (update, reboot) – one event instead of the port
              events, map changes and alerts it caused (`restartwin`),
- `ext`     – an unmanaged neighbour ("other devices" in the map) appeared or disappeared.

Every event: {at, cat, kind, sev, device_id, device, port, mac, client, text, a, b, user}.
`buckets` = counts per time slice (for the chart above the list), computed from all events of the window,
even when the list is cut by the limit. Over the limit the list is thinned evenly across the window (warnings and
critical events always stay), so the scrolling timeline does not lose the older part of a busy day.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

import json

from . import porthistory, restartwin
from .db import Tx

CATS = ("alert", "port", "client", "wifi", "change", "audit", "topo", "ext", "manual")
# alerts that belong to the map (topology): a device or a link is down, a loop, the tree rebuilds itself…
TOPO_ALERTS = ("offline", "link_down", "ext_down", "ext_link_down", "ptmp_lost", "ptmp_wrong_ap", "s2s_down",
               "loop_suspect", "mac_flap", "stp_flapping", "unmanaged_switch")
MAX_LIMIT = 5000
MAX_HOURS = 24 * 30


def state_at(tx: Any, site_id: Any, at: Any) -> dict:
    """Site state at time `at` for playback on the map: which devices were offline, which alerts were open and in what
    state the measured links were. We do not store the topology over time – only the state is played over today's map."""
    from . import wlink

    p = {"s": str(site_id), "t": at}
    alerts = tx.fetchall(
        """SELECT a.device_id, coalesce(nullif(d.identity, ''), d.serial) AS device, a.kind, a.subject,
                  a.severity::text AS severity, a.message, a.opened_at
           FROM alert a JOIN device d ON d.id = a.device_id
           WHERE d.site_id = %(s)s AND a.opened_at <= %(t)s AND (a.resolved_at IS NULL OR a.resolved_at > %(t)s)
           ORDER BY a.severity DESC, a.opened_at DESC LIMIT 200""", p)
    links = {}
    for r in tx.fetchall(
            """SELECT DISTINCT ON (s.link_id) s.link_id, s.up, s.loss FROM wlink_sample s JOIN wlink l ON l.id = s.link_id
               WHERE l.site_id = %(s)s AND s.at <= %(t)s AND s.at > %(t)s::timestamptz - interval '20 minutes'
               ORDER BY s.link_id, s.at DESC""", p):
        loss = r["loss"]
        links[str(r["link_id"])] = ("down" if not r["up"] else "bad" if loss is not None and loss >= wlink.LOSS_CRIT
                                    else "degraded" if loss is not None and loss >= wlink.LOSS_WARN else "ok")
    from . import timemachine

    return {"infra": timemachine.at(tx, site_id, at), "at": _iso(at), "offline": sorted({str(a["device_id"]) for a in alerts if a["kind"] == "offline"}),
            "alerts": [{"device_id": str(a["device_id"]), "device": a["device"], "kind": a["kind"], "subject": a["subject"],
                        "severity": a["severity"], "message": a["message"], "opened_at": a["opened_at"]} for a in alerts],
            "links": links}
LIMIT = 500
BUCKETS = 48
SEV_RANK = {"critical": 3, "warning": 2, "ok": 1, "info": 0}
# audit: only actions on the site and devices (not logins, reading secrets etc.)
AUDIT_SKIP = ("plan.", "auth.", "session.", "user.", "secret.")


def _iso(v: Any) -> str:
    return v.isoformat() if isinstance(v, dt.datetime) else str(v)


def events(tx: Tx, site_id: Any, *, hours: int = 24, minutes: int | None = None, until: dt.datetime | None = None, cats: set[str] | None = None,
           device_id: str | None = None, mac: str | None = None, limit: int = LIMIT) -> dict:
    # window: hours, or minutes (a narrow window around one event – "what happened around")
    span = max(2, min(int(minutes), MAX_HOURS * 60)) if minutes else max(1, min(int(hours), MAX_HOURS)) * 60
    until = until or dt.datetime.now(dt.timezone.utc)
    since = until - dt.timedelta(minutes=span)
    cats = {c for c in (cats or CATS) if c in CATS}
    mac = mac.upper() if mac else None
    p: dict[str, Any] = {"s": str(site_id), "a": since, "b": until, "d": device_id, "m": mac}
    devs = {str(r["id"]): (r["identity"] or r["serial"]) for r in tx.fetchall(
        "SELECT id, identity, serial FROM device WHERE site_id = %(s)s", p)}
    names = {r["mac"]: (r["note"] or r["hostname"] or r["ip"] or r["mac"]) for r in tx.fetchall(
        """SELECT c.mac, c.hostname, c.ip, n.note FROM client c LEFT JOIN client_note n ON n.mac = c.mac
           WHERE c.site_id = %(s)s""", p)}
    out: list[dict] = []
    # restart windows (update, reboot ordered from the controller): what the restart caused is left out and counted
    wins = restartwin.windows(tx, site_id, since, until) if not mac else []

    def quiet(at: Any, dev: Any, port: Any = None) -> bool:
        w = restartwin.hides(wins, at, dev, port) if wins and at is not None else None
        if w is not None:
            w["hidden"] = w.get("hidden", 0) + 1
        return w is not None

    def add(at: Any, cat: str, kind: str, sev: str = "info", **kw: Any) -> None:
        e = {"at": _iso(at), "cat": cat, "kind": kind, "sev": sev}
        e.update({k: v for k, v in kw.items() if v not in (None, "")})
        if e.get("device_id"):
            e["device"] = devs.get(str(e["device_id"]), "?")
        if e.get("mac"):
            e["client"] = names.get(e["mac"], e["mac"])
        out.append(e)

    dev_f = " AND x.device_id = %(d)s" if device_id else ""
    if ("alert" in cats or "topo" in cats) and not mac:
        kind_f = "" if "alert" in cats else " AND x.kind = ANY(string_to_array(%(k)s, ','))"
        for r in tx.fetchall(
                f"""SELECT x.id, x.device_id, x.kind, x.subject, x.severity::text AS sev, x.message, x.opened_at, x.resolved_at
                    FROM alert x JOIN device d ON d.id = x.device_id
                    WHERE d.site_id = %(s)s{dev_f}{kind_f} AND ((x.opened_at >= %(a)s AND x.opened_at < %(b)s)
                       OR (x.resolved_at >= %(a)s AND x.resolved_at < %(b)s))""", {**p, "k": ",".join(TOPO_ALERTS)}):
            sev = r["sev"] if r["sev"] in ("critical", "warning") else "info"
            if r["kind"] in restartwin.QUIET_ALERTS + TOPO_ALERTS and quiet(r["opened_at"], r["device_id"]):
                continue                    # opened by the restart (an alert from before the windows existed)
            if since <= r["opened_at"] < until:
                add(r["opened_at"], "alert", "opened", sev, device_id=str(r["device_id"]), text=r["message"],
                    a=r["kind"], port=r["subject"] or None)
            if r["resolved_at"] and since <= r["resolved_at"] < until:
                add(r["resolved_at"], "alert", "resolved", "ok", device_id=str(r["device_id"]), text=r["message"],
                    a=r["kind"], port=r["subject"] or None)
    if "port" in cats and not mac:
        # neighbours that only blinked (gone and back within half an hour, the link unchanged) are discovery noise
        for r in porthistory.quiet_neighbors(tx.fetchall(
                f"""SELECT x.at, x.device_id, x.port, x.field, x.old, x.new FROM port_event x JOIN device d ON d.id = x.device_id
                    WHERE d.site_id = %(s)s{dev_f} AND x.at >= %(a)s AND x.at < %(b)s""", p)):
            if quiet(r["at"], r["device_id"], r["port"]):
                continue
            bad = (r["field"] == "link" and r["new"] != "up") or r["field"] == "flaps" or \
                  (r["field"] == "loop" and r["new"] == "ano")
            add(r["at"], "port", r["field"], "warning" if bad else "info", device_id=str(r["device_id"]), port=r["port"],
                text=porthistory.describe(r), a=r["old"], b=r["new"])
    if "client" in cats:
        mac_f = " AND mac = %(m)s" if mac else ""
        for r in tx.fetchall(
                f"""SELECT mac, started_at, ended_at, wifi, device, port, ssid FROM client_session
                    WHERE site_id = %(s)s{mac_f} AND ((started_at >= %(a)s AND started_at < %(b)s)
                       OR (ended_at >= %(a)s AND ended_at < %(b)s))""", p):
            if device_id and r["device"] != devs.get(device_id):
                continue
            where = {"via": r["device"], "port": r["ssid"] if r["wifi"] else r["port"], "wifi": bool(r["wifi"])}
            if since <= r["started_at"] < until:
                add(r["started_at"], "client", "connected", mac=r["mac"], **where)
            if r["ended_at"] and since <= r["ended_at"] < until:
                add(r["ended_at"], "client", "disconnected", mac=r["mac"], **where)
    if "wifi" in cats:
        mac_f = " AND x.mac = %(m)s" if mac else ""
        for r in tx.fetchall(
                f"""SELECT x.at, x.device_id, x.mac, x.kind, x.iface, x.signal, x.ft, x.reason FROM wifi_event x
                    WHERE x.site_id = %(s)s{dev_f}{mac_f} AND x.at >= %(a)s AND x.at < %(b)s
                      AND x.kind IN ('roamed', 'auth_fail')""", p):
            add(r["at"], "wifi", r["kind"], "warning" if r["kind"] == "auth_fail" else "info", device_id=str(r["device_id"]),
                mac=r["mac"], port=r["iface"], text=r["reason"], a=r["signal"], b=bool(r["ft"]))
    if "change" in cats and not mac:
        for r in tx.fetchall(
                f"""SELECT x.id, x.device_id, x.module, x.summary, x.status::text AS status, x.finished_at, u.email
                    FROM config_plan x JOIN device d ON d.id = x.device_id
                    LEFT JOIN app_user u ON u.id = COALESCE(x.approved_by, x.created_by)
                    WHERE d.site_id = %(s)s{dev_f} AND x.finished_at >= %(a)s AND x.finished_at < %(b)s
                      AND x.status::text IN ('applied', 'failed', 'rolled_back')""", p):
            add(r["finished_at"], "change", r["status"], "info" if r["status"] == "applied" else "warning",
                device_id=str(r["device_id"]), text=r["summary"], a=r["module"], b=r["id"], user=r["email"])
    if "manual" in cats and not mac:
        # changes made on the device by hand (manual.py); what the controller did itself ("own") is not one
        for r in tx.fetchall(
                f"""SELECT x.id, x.at, x.device_id, x.actor, x.origin, x.summary, x.n, x.commands, x.decision
                    FROM config_change x JOIN device d ON d.id = x.device_id
                    WHERE d.site_id = %(s)s{dev_f} AND x.source = 'outside' AND x.at >= %(a)s AND x.at < %(b)s
                      AND (x.decision IS NULL OR x.decision <> 'own')""", p):
            cmds = [str(c.get("text") or "")[:160] for c in (r["commands"] if isinstance(r["commands"], list) else [])
                    if isinstance(c, dict) and c.get("op") != "-"]
            add(r["at"], "manual", r["decision"] or "open", "info" if r["decision"] else "warning",
                device_id=str(r["device_id"]), user=r["actor"], text=r["summary"], a=r["origin"], b=r["n"],
                commands=cmds[:4] or None)
    if "audit" in cats and not mac:
        targets = [f"site:{site_id}"] + ([f"device:{device_id}"] if device_id else [f"device:{d}" for d in devs])
        if device_id:
            targets = targets[1:]
        if targets:
            for r in tx.fetchall(
                    """SELECT x.at, x.action, x.target, u.email FROM audit_log x LEFT JOIN app_user u ON u.id = x.user_id
                       WHERE x.target = ANY(string_to_array(%(t)s, ',')) AND x.at >= %(a)s AND x.at < %(b)s
                         AND x.user_id IS NOT NULL""", {**p, "t": ",".join(targets)}):
                if r["action"].startswith(AUDIT_SKIP):
                    continue
                did = r["target"].split(":", 1)[1] if r["target"].startswith("device:") else None
                add(r["at"], "audit", r["action"], device_id=did, user=r["email"])
    if ("topo" in cats or "ext" in cats) and not mac:
        for e in topo_changes(tx, site_id, since, until, devices="topo" in cats, ext="ext" in cats):
            if device_id and device_id not in (e.get("device_id"), e.get("parent_id")):
                continue
            # a map change of a covered device, or a neighbour "leaving" a device that is just restarting
            if quiet(e["at"], e.get("device_id") if e["cat"] == "topo" else e.get("parent_id")):
                continue
            at = e.pop("at")
            add(at, e.pop("cat"), e.pop("kind"), e.pop("sev"), **e)
    # one event per restart window instead of what it hid
    if cats & {"topo", "port", "alert", "audit"}:
        for w in wins:
            if since <= w["start"] < until and (not device_id or device_id in w["covered"]):
                add(w["start"], "topo", "restart", device_id=w["device_id"], node=devs.get(w["device_id"], "?"),
                    a=w["kind"], b=w["version"], user=w["user"], hidden=w.get("hidden", 0),
                    below=len(w["covered"]) - 1, until=_iso(w["end"]))
    out.sort(key=lambda e: e["at"], reverse=True)
    # chart: counts per slice, the worst severity in the slice
    step = (until - since) / BUCKETS
    buckets = [{"at": _iso(since + step * i), "n": 0, "sev": "info"} for i in range(BUCKETS)]
    for e in out:
        t = dt.datetime.fromisoformat(e["at"])
        i = min(BUCKETS - 1, max(0, int((t - since) / step)))
        b = buckets[i]
        b["n"] += 1
        if SEV_RANK[e["sev"]] > SEV_RANK[b["sev"]] and e["sev"] != "ok":
            b["sev"] = e["sev"]
    return {"since": _iso(since), "until": _iso(until), "minutes": span, "total": len(out), "events": thin(out, limit),
            "buckets": buckets, "step_seconds": int(step.total_seconds()),
            "devices": [{"id": k, "name": v} for k, v in sorted(devs.items(), key=lambda x: x[1].lower())]}


def thin(out: list[dict], limit: int) -> list[dict]:
    """At most `limit` events (newest first). Over the limit warnings and critical events stay and the rest is picked
    evenly across the window – cutting off the oldest part would leave an empty gap in a busy day."""
    limit = max(1, min(int(limit), MAX_LIMIT))
    if len(out) <= limit:
        return out
    keep = [e for e in out if e["sev"] in ("critical", "warning")][:limit]
    rest = [e for e in out if e["sev"] not in ("critical", "warning")]
    room = limit - len(keep)
    if room > 0 and rest:
        step = len(rest) / room
        keep += [rest[int(i * step)] for i in range(room)]
    keep.sort(key=lambda e: e["at"], reverse=True)
    return keep


def _upstream(nodes: dict, nid: str) -> tuple[str | None, str | None, bool]:
    """(parent id, port on it, through an unmanaged switch) – estimated switches (`hub-N`) have no stable id, so they are
    skipped up to the nearest real node."""
    n = nodes.get(nid) or {}
    par, port, via = n.get("parent"), n.get("pp"), False
    guard = 0
    while par and str(par).startswith("hub-") and guard < 20:
        h = nodes.get(par) or {}
        par, port, via, guard = h.get("parent"), h.get("pp"), True, guard + 1
    return par, port, via


def topo_changes(tx: Tx, site_id: Any, since: dt.datetime, until: dt.datetime, *, devices: bool = True,
                 ext: bool = False) -> list[dict]:
    """Map changes between consecutive topology snapshots: a device / foreign node appeared, disappeared or hangs
    elsewhere; with `ext` also unmanaged neighbours. The map settles a new connection only after several inventories
    (infra.learn), so these are real changes, not one-off noise. The previous snapshot before `since` is the baseline."""
    rows = tx.fetchall(
        """SELECT s.at,
                  (SELECT coalesce(jsonb_agg(jsonb_build_object('id', n->'id', 'label', n->'label', 'parent', n->'parent',
                                                                'pp', n->'parent_port')), '[]'::jsonb)
                   FROM jsonb_array_elements(coalesce(s.data->'nodes', '[]'::jsonb)) n) AS nodes,
                  coalesce(s.data->'externals', '[]'::jsonb) AS ext
           FROM infra_snapshot s
           WHERE s.site_id = %(s)s AND s.at < %(b)s
             AND s.at >= coalesce((SELECT max(x.at) FROM infra_snapshot x WHERE x.site_id = %(s)s AND x.at < %(a)s), %(a)s)
           ORDER BY s.at""", {"s": str(site_id), "a": since, "b": until})

    def load(v: Any) -> list:
        return (json.loads(v) if isinstance(v, str) else v) or []

    out: list[dict] = []
    prev: dict | None = None
    for r in rows:
        nodes = {str(n["id"]): n for n in load(r["nodes"]) if n.get("id")}
        exts = {f"{x.get('label')}|{x.get('address') or ''}": x for x in load(r["ext"]) if x.get("label")}
        cur = {"nodes": nodes, "ext": exts}
        if prev is not None and r["at"] >= since:
            pn = prev["nodes"]

            def where(ns: dict, nid: str) -> dict:
                par, port, via = _upstream(ns, nid)
                return {"pid": par, "parent": (ns.get(par) or {}).get("label") if par else None, "pport": port, "hub": via}

            def ev(kind: str, nid: str, sev: str, old: dict | None, new: dict | None, label: str) -> None:
                e = {"at": r["at"], "cat": "topo", "kind": kind, "sev": sev, "node": label,
                     "device_id": nid if not nid.startswith(("xt-", "hub-")) else None}
                for side, w in (("from", old), ("to", new)):
                    if w and w["parent"]:
                        e[side] = w["parent"] + (f" · {w['pport']}" if w["pport"] else "") + (" ⋯" if w["hub"] else "")
                e["parent_id"] = (new or old or {}).get("pid")
                out.append(e)

            if devices:
                for nid in sorted(set(nodes) | set(pn)):
                    if nid.startswith("hub-"):
                        continue
                    if nid not in pn:
                        ev("added", nid, "info", None, where(nodes, nid), str(nodes[nid].get("label") or nid))
                    elif nid not in nodes:
                        ev("removed", nid, "warning", where(pn, nid), None, str(pn[nid].get("label") or nid))
                    else:
                        a, b = where(pn, nid), where(nodes, nid)
                        if (a["pid"], a["pport"]) != (b["pid"], b["pport"]):
                            ev("moved", nid, "warning", a, b, str(nodes[nid].get("label") or nid))
            if ext:
                pe = prev["ext"]
                for k in sorted(set(exts) | set(pe)):
                    x, old = exts.get(k), pe.get(k)
                    if (x is None) == (old is None):
                        continue
                    y = x or old
                    ns = nodes if x else pn
                    par = str(y.get("parent") or "")
                    out.append({"at": r["at"], "cat": "ext", "kind": "added" if x else "removed", "sev": "info",
                                "node": str(y.get("label")), "port": y.get("port"), "parent_id": par or None,
                                "via": (ns.get(par) or {}).get("label") if par else None, "ip": y.get("address")})
        prev = cur
    return out
