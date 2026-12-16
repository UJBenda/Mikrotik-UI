"""Time travel on the site map and MAC flapping between ports.

The map in the past is composed from three sources:
- `infra_snapshot` – the device tree (who hangs on whom and through which port), device state, ports and uplinks to
  the internet. Stored only on change, so it takes little space;
- `client_move` – where each client moved (device, port / SSID); the location at time T is the last move before T;
- `client_session` – whether the client was connected at time T at all.

From `client_move` MAC flapping is watched as well: a wired client that repeatedly appears alternately on different
ports means a loop, a duplicate MAC or a faulty switch on the way.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any

from .db import Database, Tx, operator_scope, tenant_scope

log = logging.getLogger("mtcontroller.timemachine")
EVERY_S = 300                    # how often the site topology is compared with the last snapshot
KEEP_DAYS = 30
FLAP_WINDOW_MIN = 60
FLAP_MOVES = 4                   # this many moves per window = flapping
LOOP_MACS = 5                    # this many flapping MACs at once = suspected loop
_last: dict[str, float] = {}
_last_prune = 0.0
# what of a map node belongs into the snapshot (without load and clients – those are composed from moves)
_NODE_KEYS = ("id", "kind", "guess", "label", "model", "role", "state", "version", "stp_root", "stp_priority", "poe_w",
              "ports", "wans", "members", "parent", "level", "uplink_port", "parent_port")


def slim(view: dict) -> dict:
    """Map → snapshot: only structure and state, without clients and without numbers that change all the time (CPU, RAM)."""
    return {"nodes": [{k: n.get(k) for k in _NODE_KEYS if k in n} for n in view.get("nodes") or []],
            "externals": view.get("externals") or [], "wans": view.get("wans") or []}


def signature(snap: dict) -> str:
    stable = {"nodes": [{k: v for k, v in n.items() if k != "poe_w"} for n in snap["nodes"]], "externals": snap["externals"],
              "wans": snap.get("wans")}
    return hashlib.sha1(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()


def store(tx: Tx, tenant_id: Any, site_id: Any, view: dict) -> bool:
    """Stores a snapshot if the topology changed since the last one. Returns whether it stored."""
    snap = slim(view)
    if not snap["nodes"]:
        return False
    sig = signature(snap)
    last = tx.fetchone("SELECT sig FROM infra_snapshot WHERE site_id = %(s)s ORDER BY at DESC LIMIT 1", {"s": str(site_id)})
    if last and last["sig"] == sig:
        return False
    tx.execute("INSERT INTO infra_snapshot (tenant_id, site_id, sig, data) VALUES (%(t)s, %(s)s, %(g)s, %(d)s)",
               {"t": str(tenant_id), "s": str(site_id), "g": sig, "d": json.loads(json.dumps(snap, default=str))})
    return True


def snapshot(db: Database, force: bool = False) -> int:
    """Worker step: for sites that are due compares the map with the last snapshot. Returns the number of new snapshots."""
    from . import infra

    global _last_prune
    with operator_scope(db) as tx:
        sites = tx.fetchall("""SELECT DISTINCT tenant_id, site_id FROM device
                               WHERE state IN ('adopted', 'offline') AND site_id IS NOT NULL""")
        if time.monotonic() - _last_prune > 3600:
            _last_prune = time.monotonic()
            # the newest snapshot of a site always stays (the topology may not change for months)
            tx.execute("""DELETE FROM infra_snapshot s WHERE s.at < now() - make_interval(days => %(d)s)
                          AND EXISTS (SELECT 1 FROM infra_snapshot n WHERE n.site_id = s.site_id AND n.at > s.at)""",
                       {"d": KEEP_DAYS})
            tx.execute("""DELETE FROM client_move m WHERE m.at < now() - make_interval(days => %(d)s)
                          AND EXISTS (SELECT 1 FROM client_move n WHERE n.site_id = m.site_id AND n.mac = m.mac AND n.at > m.at)""",
                       {"d": KEEP_DAYS})
    n = 0
    for s in sites:
        key = str(s["site_id"])
        if not force and time.monotonic() - _last.get(key, 0) < EVERY_S:
            continue
        _last[key] = time.monotonic()
        try:
            with tenant_scope(db, s["tenant_id"]) as tx:
                # the regular step is the only place where the map memory learns (the parent changes only after HOLD matching steps)
                n += store(tx, s["tenant_id"], s["site_id"], infra.site_view(tx, s["site_id"], learn_tenant=s["tenant_id"]))
        except Exception:
            log.exception("lokalita %s: snímek topologie selhal", key)
    return n


def record_moves(tx: Tx, tenant_id: Any, site_id: Any, rows: list[dict]) -> int:
    """After the client inventory records who is elsewhere than last time (new device or port; for Wi-Fi another AP)."""
    rows = [{"mac": r["mac"], "device_id": str(r["device_id"]), "port": r.get("port"), "ssid": r.get("ssid"),
             "firm": bool(r.get("firm", True))} for r in rows if r.get("device_id")]
    if not rows:
        return 0
    return tx.execute(
        """INSERT INTO client_move (tenant_id, site_id, mac, device_id, port, ssid, firm)
           SELECT %(t)s, %(s)s, x.mac, x.device_id::uuid, x.port, x.ssid, coalesce(x.firm, true)
           FROM jsonb_to_recordset(%(rows)s) AS x(mac text, device_id text, port text, ssid text, firm boolean)
           LEFT JOIN LATERAL (SELECT device_id, port FROM client_move m WHERE m.site_id = %(s)s AND m.mac = x.mac
                              ORDER BY m.at DESC, m.id DESC LIMIT 1) l ON true
           WHERE l.device_id IS NULL OR l.device_id <> x.device_id::uuid OR l.port IS DISTINCT FROM x.port""",
        {"t": str(tenant_id), "s": str(site_id), "rows": rows}) or 0


def sessions_at(tx: Tx, site_id: Any, when: Any) -> list[dict]:
    """Clients connected at time `when` and the place of their last move before it (device, port / SSID)."""
    p = {"s": str(site_id), "t": when}
    return [dict(r) for r in tx.fetchall(
        """SELECT s.mac, s.wifi, s.device AS device_name, s.port AS s_port, s.ssid AS s_ssid, s.vlan,
                  m.device_id, m.port, m.ssid, c.ip, c.hostname
           FROM client_session s
           LEFT JOIN LATERAL (SELECT device_id, port, ssid FROM client_move m WHERE m.site_id = s.site_id AND m.mac = s.mac
                              AND m.at <= %(t)s ORDER BY m.at DESC, m.id DESC LIMIT 1) m ON true
           LEFT JOIN client c ON c.site_id = s.site_id AND c.mac = s.mac
           WHERE s.site_id = %(s)s AND s.started_at <= %(t)s AND (s.ended_at IS NULL OR s.ended_at > %(t)s)
           ORDER BY s.mac""", p)]


def at(tx: Tx, site_id: Any, when: Any) -> dict | None:
    """Site map at time `when`: the last topology snapshot before it + clients connected then, at the place of their last
    move. None = there is no snapshot from that time yet."""
    from . import clientmeta

    p = {"s": str(site_id), "t": when}
    snap = tx.fetchone("SELECT at, data FROM infra_snapshot WHERE site_id = %(s)s AND at <= %(t)s ORDER BY at DESC LIMIT 1", p)
    if not snap:
        return None
    data = snap["data"] if isinstance(snap["data"], dict) else json.loads(snap["data"])
    nodes = data.get("nodes") or []
    by_id = {n["id"]: n for n in nodes}
    by_label = {str(n.get("label")): n for n in nodes if n.get("kind") != "hub"}
    cl = sessions_at(tx, site_id, when)
    for n in nodes:
        n["clients"] = []
        n.setdefault("cpu", None)
        n.setdefault("mem", None)
    placed = []
    for c in cl:
        # without a move record (older data) the place where the session started applies
        node = by_id.get(str(c["device_id"])) if c["device_id"] else by_label.get(str(c["device_name"]))
        if node is None:
            continue
        row = {"mac": c["mac"], "ip": c["ip"], "hostname": c["hostname"], "device_id": node["id"],
               "port": c["port"] if c["device_id"] else c["s_port"], "vlan": c["vlan"],
               "ssid": (c["ssid"] if c["device_id"] else c["s_ssid"]), "signal": None}
        node["clients"].append(row)
        placed.append(row)
    clientmeta.annotate(tx, placed)
    # clients behind a guessed unmanaged switch belong under its node, not under the device above it
    for h in nodes:
        if h.get("kind") == "hub" and h.get("guess") and h.get("parent") in by_id:
            par = by_id[h["parent"]]
            mine = [c for c in par["clients"] if c.get("port") == h.get("parent_port") and not c.get("ssid")]
            h["clients"] = mine
            par["clients"] = [c for c in par["clients"] if c not in mine]
    return {"snapshot_at": snap["at"], "nodes": nodes, "externals": data.get("externals") or [],
            "wans": data.get("wans") or [], "warnings": []}


def alerts(tx: Tx) -> list[dict]:
    """MAC flapping: a wired client with at least FLAP_MOVES moves per hour that returns to the same places.
    Several such clients at once in one site = suspected loop.
    Only certain locations count (edge port). A location guessed on a backbone port changes by itself between inventories."""
    rows = tx.fetchall(
        """SELECT m.tenant_id, m.site_id, m.mac, count(*) AS moves,
                  count(DISTINCT (m.device_id, m.port)) AS places,
                  (array_agg(m.device_id ORDER BY m.at DESC))[1] AS device_id,
                  string_agg(DISTINCT coalesce(nullif(d.identity, ''), d.serial) || ' ' || coalesce(m.port, '?'), ', ') AS where_,
                  coalesce(nullif(max(c.hostname), ''), m.mac) AS name
           FROM client_move m JOIN device d ON d.id = m.device_id
           LEFT JOIN client c ON c.site_id = m.site_id AND c.mac = m.mac
           WHERE m.at > now() - make_interval(mins => %(w)s) AND m.ssid IS NULL AND m.firm AND coalesce(m.port, '?') <> '?'
           GROUP BY m.tenant_id, m.site_id, m.mac
           HAVING count(*) >= %(n)s AND count(DISTINCT (m.device_id, m.port)) BETWEEN 2 AND count(*) - 1""",
        {"w": FLAP_WINDOW_MIN, "n": FLAP_MOVES})
    out, by_site = [], {}
    for r in rows:
        by_site.setdefault(str(r["site_id"]), []).append(r)
    for rs in by_site.values():
        if len(rs) >= LOOP_MACS:
            places = sorted({p for r in rs for p in str(r["where_"]).split(", ")})
            out.append({"tenant_id": rs[0]["tenant_id"], "device_id": rs[0]["device_id"], "kind": "loop_suspect",
                        "subject": "smyčka", "severity": "critical",
                        "message": f"podezření na smyčku v síti: {len(rs)} klientů přeskakuje mezi porty "
                                   f"({', '.join(places[:6])}{'…' if len(places) > 6 else ''})"})
            continue
        for r in rs:
            out.append({"tenant_id": r["tenant_id"], "device_id": r["device_id"], "kind": "mac_flap",
                        "subject": r["mac"], "severity": "warning",
                        "message": f"{r['name']} přeskakuje mezi porty ({r['where_']}) – {r['moves']}× za hodinu; "
                                   f"smyčka, dvě zařízení se stejnou MAC nebo vadný switch po cestě"})
    return out
