"""Incidents: device outages merged by topology.

When a switch goes down, everything behind it stops reporting too, and previously an alert came for every device
separately. Here the open "offline" alerts of one site become an incident:

- **cause** = the unreachable device closest to the gateway (its parent in the map is reachable, or it has none),
- **consequences** = unreachable devices below it (the path to the gateway goes through the cause),
- an incident is created only from two devices; a lone outage stays an ordinary alert.

For the cause the port on the device above it is read: link down = cable, module or power; link up and the device
silent = freeze or configuration. When the cause is the root of the map (gateway), it is the internet, power or the
gateway. Alerts in an incident are not sent separately – one notification goes at the start and one at the end
(notify.py). When an incident ends and some device has not returned, it is released and reported separately (or in
a new incident).
"""

from __future__ import annotations

from typing import Any

from .db import Database, Tx, operator_scope

# merge = merge; wait_s = how long the outage notification waits for correlation; effects = report consequences
# separately too; remind_h = remind of an ongoing incident after this many hours (0 = no reminder)
DEFAULTS: dict[str, Any] = {"merge": True, "wait_s": 90, "effects": False, "remind_h": 0}
LIMITS = {"wait_s": (0, 600), "remind_h": (0, 48)}
MAX_NAMES = 6          # how many consequence names are listed in the message, the rest only by count (+3)


def settings(raw: Any) -> dict:
    """Stored settings completed with default values; nonsensical values are replaced by defaults."""
    raw = raw if isinstance(raw, dict) else {}
    out = dict(DEFAULTS)
    for k, v in raw.items():
        if k in LIMITS and isinstance(v, int) and not isinstance(v, bool) and LIMITS[k][0] <= v <= LIMITS[k][1]:
            out[k] = v
        elif k in DEFAULTS and k not in LIMITS and isinstance(v, bool):
            out[k] = v
    return out


def clean(data: Any) -> dict:
    """Validates the settings from the form; only values different from the defaults are stored."""
    from .services import ServiceError

    if not isinstance(data, dict):
        raise ServiceError("čekám objekt s nastavením")
    out = {}
    for k, v in data.items():
        if k in LIMITS:
            lo, hi = LIMITS[k]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ServiceError(f"{k}: celé číslo {lo}–{hi}")
        elif k in DEFAULTS:
            if not isinstance(v, bool):
                raise ServiceError(f"{k}: ano nebo ne")
        else:
            raise ServiceError(f"neznámé nastavení {k}")
        if v != DEFAULTS[k]:
            out[k] = v
    return out


def plan(nodes: list[dict], offline: set[str]) -> list[dict]:
    """Outage groups from the site tree. nodes: [{id, parent, parent_port, …}], offline: ids of unreachable devices.

    Returns [{root, effects: [id…]}] only for groups with at least one consequence; consequences are sorted from the
    cause down."""
    by_id = {n["id"]: n for n in nodes}
    top: dict[str, str] = {}
    depth: dict[str, int] = {}
    for did in offline:
        if did not in by_id:
            continue
        cur, steps, seen = did, 0, {did}
        while True:
            par = by_id[cur].get("parent")
            if not par or par not in offline or par not in by_id:
                break
            if par in seen:                 # a cycle in the map data: all in it get the same cause
                cur = min(seen)
                break
            cur = par
            seen.add(cur)
            steps += 1
        top[did], depth[did] = cur, steps
    groups: dict[str, list[str]] = {}
    for did, root in top.items():
        groups.setdefault(root, [])
        if did != root:
            groups[root].append(did)
    out = []
    for root in sorted(groups, key=lambda r: str(by_id[r].get("label") or r)):
        eff = sorted(groups[root], key=lambda d: (depth[d], str(by_id[d].get("label") or d)))
        if eff:
            out.append({"root": root, "effects": eff})
    return out


def cause_of(root: dict, parent: dict | None, port_running: bool | None) -> str:
    """gateway = the cause is the map root; link_down / no_response by the port above the cause; unknown = cannot tell."""
    if not root.get("parent"):
        return "gateway"
    if parent is None or parent.get("kind") == "hub" or port_running is None:
        return "unknown"
    return "no_response" if port_running else "link_down"


def _names(labels: list[str]) -> str:
    if len(labels) <= MAX_NAMES:
        return ", ".join(labels)
    return ", ".join(labels[:MAX_NAMES]) + f" (+{len(labels) - MAX_NAMES})"


def describe(cause: str, root: str, parent: str | None, port: str | None, effects: list[str], clients: int) -> tuple[str, str]:
    """(title, message) of an incident – in Czech, translated only when shown and sent."""
    n = len(effects)
    title = f"{root} je nedostupný a s ním {n} zařízení za ním" if cause != "gateway" else f"Lokalita je nedostupná – {root} a {n} zařízení za ním"
    if cause == "gateway":
        why = f"{root} je kořen sítě a neodpovídá – výpadek internetu, napájení nebo brány samotné"
    elif cause == "link_down":
        why = f"spoj {parent} ↔ {root} je dole (port {port} na {parent} nemá linku) – kabel, optický modul nebo napájení {root}"
    elif cause == "no_response":
        why = f"port {port} na {parent} linku má, ale {root} neodpovídá – zamrznutí, konfigurace nebo síť správy"
    else:
        why = f"{root} je z nedostupných zařízení nejblíž k bráně – stav spoje nad ním zatím není znám"
    # whole sentences in one piece (not composed from parts) so they can be translated by template
    if clients:
        return title, f"Příčina: {why}. Nedostupné kvůli tomu: {_names(effects)}. Klientů za nimi: {clients}."
    return title, f"Příčina: {why}. Nedostupné kvůli tomu: {_names(effects)}."


def _duration(seconds: float) -> str:
    m = max(1, round(seconds / 60))
    return f"{m} min" if m < 120 else f"{m // 60} h {m % 60} min"


def _port_running(inv: dict, port: str | None) -> bool | None:
    rows = (inv or {}).get("interfaces")
    rows = rows.get("data") if isinstance(rows, dict) else rows
    for i in rows or []:
        if isinstance(i, dict) and i.get("name") == port:
            return str(i.get("running")).lower() == "true"
    return None


def _site_groups(tx: Tx, site_id: str, offline: set[str], since: Any) -> list[dict]:
    """Site outage groups including the cause description."""
    from . import infra, inventory

    devs = tx.fetchall("""SELECT id, serial, identity, model, role::text AS role, state::text AS state, ros_version, inventory_at
                          FROM device WHERE site_id = %(s)s AND state <> 'removed'""", {"s": site_id})
    invs = {str(d["id"]): inventory.load(tx, d["id"], infra.SECTIONS) for d in devs}
    tree = infra.site_infra(devs, invs, infra.load_state(tx, site_id))
    by_id = {n["id"]: n for n in tree["nodes"]}
    inv_at = {str(d["id"]): d["inventory_at"] for d in devs}
    out = []
    for g in plan(tree["nodes"], offline):
        root = by_id[g["root"]]
        parent = by_id.get(root.get("parent") or "")
        running = None
        # the state of the port above the cause counts only when the parent read it after the outage began
        if parent and parent.get("kind") != "hub" and inv_at.get(parent["id"]) and since.get(g["root"]) \
                and inv_at[parent["id"]] > since[g["root"]]:
            running = _port_running(invs.get(parent["id"], {}), root.get("parent_port"))
        cause = cause_of(root, parent, running)
        members = [g["root"], *g["effects"]]
        clients = sum(len(by_id[m].get("clients") or []) for m in members)
        labels = [str(by_id[m].get("label") or m) for m in g["effects"]]
        title, msg = describe(cause, str(root.get("label") or g["root"]), str(parent.get("label")) if parent else None,
                              root.get("parent_port"), labels, clients)
        detail = {"cause": cause, "parent": {"id": parent["id"], "label": parent.get("label"), "port": root.get("parent_port")} if parent else None,
                  "clients": clients,
                  "members": [{"id": m, "label": by_id[m].get("label"), "parent": by_id[m].get("parent"),
                               "role": "root" if m == g["root"] else "effect"} for m in members]}
        out.append({"root": g["root"], "effects": g["effects"], "cause": cause, "title": title, "message": msg, "detail": detail})
    return out


def _release(tx: Tx, where: str, params: dict) -> None:
    """Removes open alerts from the incident; those that were silent because of it are reported separately."""
    tx.execute(f"""UPDATE alert SET incident_id = NULL, incident_role = NULL,
                       notified_open = CASE WHEN incident_quiet THEN false ELSE notified_open END,
                       notified_close = CASE WHEN incident_quiet THEN false ELSE notified_close END,
                       incident_quiet = false
                   WHERE resolved_at IS NULL AND {where}""", params)


def reconcile(db: Database) -> tuple[int, int]:
    """Creates, updates and closes incidents by the open "offline" alerts. Returns (opened, closed)."""
    opened = closed = 0
    with operator_scope(db) as tx:
        rows = tx.fetchall(
            """SELECT a.id, a.tenant_id, a.device_id, a.opened_at, a.incident_id, d.site_id, s.incident_conf
               FROM alert a JOIN device d ON d.id = a.device_id JOIN site s ON s.id = d.site_id
               WHERE a.resolved_at IS NULL AND a.kind = 'offline'""")
        existing = {str(r["root_device_id"]): r for r in tx.fetchall(
            "SELECT id, tenant_id, site_id, root_device_id, opened_at FROM incident WHERE resolved_at IS NULL")}
        by_site: dict[str, list[dict]] = {}
        for r in rows:
            by_site.setdefault(str(r["site_id"]), []).append(r)
        wanted: dict[str, dict] = {}
        for sid, alerts in by_site.items():
            conf = settings(alerts[0]["incident_conf"])
            if not conf["merge"] or len(alerts) < 2:
                continue
            since = {str(a["device_id"]): a["opened_at"] for a in alerts}
            alert_of = {str(a["device_id"]): a for a in alerts}
            for g in _site_groups(tx, sid, set(since), since):
                wanted[g["root"]] = g | {"site_id": sid, "tenant_id": str(alerts[0]["tenant_id"]), "conf": conf, "alert_of": alert_of}
        # incidents whose cause has passed (or no longer has consequences) are closed
        for root, inc in existing.items():
            if root in wanted:
                continue
            total = tx.fetchone("SELECT count(*) AS n FROM alert WHERE incident_id = %(i)s", {"i": inc["id"]})["n"]
            left = tx.fetchall("""SELECT COALESCE(d.identity, d.serial) AS label FROM alert a JOIN device d ON d.id = a.device_id
                                  WHERE a.incident_id = %(i)s AND a.resolved_at IS NULL ORDER BY 1""", {"i": inc["id"]})
            took = _duration((tx.fetchone("SELECT extract(epoch FROM now() - %(o)s::timestamptz) AS s", {"o": inc["opened_at"]})["s"]))
            if left:
                note = f"Trvalo {took}. Vrátilo se {total - len(left)} z {total} zařízení; stále nedostupné: {_names([x['label'] for x in left])}."
            else:
                note = f"Trvalo {took}. Všechna zařízení ({total}) se vrátila."
            tx.execute("UPDATE incident SET resolved_at = now(), resolution = %(n)s WHERE id = %(i)s", {"n": note, "i": inc["id"]})
            _release(tx, "incident_id = %(i)s", {"i": inc["id"]})
            closed += 1
        for root, g in wanted.items():
            inc = existing.get(root)
            if inc:
                iid = inc["id"]
                tx.execute("UPDATE incident SET cause = %(c)s, title = %(t)s, message = %(m)s, detail = %(d)s WHERE id = %(i)s",
                           {"c": g["cause"], "t": g["title"], "m": g["message"], "d": g["detail"], "i": iid})
            else:
                first = min(g["alert_of"][m]["opened_at"] for m in [root, *g["effects"]])
                iid = tx.fetchone(
                    """INSERT INTO incident (tenant_id, site_id, root_device_id, cause, title, message, detail, opened_at)
                       VALUES (%(t)s, %(s)s, %(r)s, %(c)s, %(ti)s, %(m)s, %(d)s, %(o)s) RETURNING id""",
                    {"t": g["tenant_id"], "s": g["site_id"], "r": root, "c": g["cause"], "ti": g["title"], "m": g["message"],
                     "d": g["detail"], "o": first})["id"]
                opened += 1
            ids = {g["alert_of"][root]["id"]: "root"} | {g["alert_of"][m]["id"]: "effect" for m in g["effects"]}
            # what no longer belongs to the incident (the device returned into another branch) is released
            _release(tx, "incident_id = %(i)s AND NOT (id = ANY(string_to_array(%(ids)s, ',')::bigint[]))",
                     {"i": iid, "ids": ",".join(str(x) for x in ids)})
            for aid, role in ids.items():
                # consequences may also go separately (setting); the cause is always replaced by the incident notification
                quiet = role == "root" or not g["conf"]["effects"]
                tx.execute(
                    """UPDATE alert SET incident_id = %(i)s, incident_role = %(r)s,
                           incident_quiet = incident_quiet OR (%(q)s::boolean AND NOT notified_open),
                           notified_open = notified_open OR %(q)s::boolean,
                           notified_close = notified_close OR %(q)s::boolean
                       WHERE id = %(a)s""", {"i": iid, "r": role, "q": quiet, "a": aid})
    return opened, closed


def listing(tx: Tx, all_: bool = False) -> list[dict]:
    """Tenant incidents (open, with all_ also closed within 7 days) including members."""
    rows = tx.fetchall(
        f"""SELECT i.id, i.site_id, s.name AS site, i.root_device_id, i.cause, i.severity::text AS severity, i.title, i.message,
                   i.resolution, i.detail, i.opened_at, i.resolved_at, i.acknowledged_at, u.email AS acknowledged_by, i.notified_open
            FROM incident i JOIN site s ON s.id = i.site_id LEFT JOIN app_user u ON u.id = i.acknowledged_by
            WHERE {"i.resolved_at IS NULL OR i.resolved_at > now() - make_interval(days => 7)" if all_ else "i.resolved_at IS NULL"}
            ORDER BY i.resolved_at IS NULL DESC, i.opened_at DESC LIMIT 100""")
    if not rows:
        return []
    members = tx.fetchall(
        """SELECT a.incident_id, a.id AS alert_id, a.device_id, COALESCE(d.identity, d.serial) AS label, a.incident_role AS role,
                  a.opened_at, a.resolved_at
           FROM alert a JOIN device d ON d.id = a.device_id
           WHERE a.incident_id = ANY(string_to_array(%(ids)s, ',')::bigint[]) ORDER BY a.opened_at, 4""",
        {"ids": ",".join(str(r["id"]) for r in rows)})
    for r in rows:
        r["members"] = [m for m in members if m["incident_id"] == r["id"]]
    return rows


def acknowledge(tx: Tx, incident_id: int, user_id: Any) -> dict:
    """Acknowledges the incident and all its open alerts."""
    from .services import NotFound

    r = tx.fetchone("""UPDATE incident SET acknowledged_by = %(u)s, acknowledged_at = now()
                       WHERE id = %(i)s AND resolved_at IS NULL AND acknowledged_at IS NULL RETURNING id, tenant_id, title""",
                    {"u": str(user_id), "i": incident_id})
    if not r:
        raise NotFound("incident neexistuje nebo je už potvrzený")
    tx.execute("""UPDATE alert SET acknowledged_by = %(u)s, acknowledged_at = now()
                  WHERE incident_id = %(i)s AND resolved_at IS NULL AND acknowledged_at IS NULL""", {"u": str(user_id), "i": incident_id})
    return r
