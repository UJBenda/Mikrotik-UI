"""Port history (UniFi Port Time Machine): what changed on a port and when.

At every inventory the state of the physical ports is compared with the previous inventory and the changes are
stored in `port_event`. A property is compared only when both inventories contain the section it comes from – an
outage of one REST section thus does not produce false changes.
"""

from __future__ import annotations

import re
from typing import Any

from .translate import _T

PHYS_RE = re.compile(r"^(ether|sfp|combo|qsfp)")

# property → inventory section it comes from
SOURCES = {
    "link": ("interfaces",), "disabled": ("interfaces",), "comment": ("interfaces",),
    "flaps": ("interfaces",),
    "rate": ("ethernet_monitor",), "duplex": ("ethernet_monitor",),
    "poe": ("ethernet",), "poe_status": ("poe_monitor",), "loop": ("ethernet",),
    "pvid": ("bridge_ports",), "tagged": ("bridge_vlans",), "stp_role": ("stp_ports",),
    "neighbor": ("neighbors",), "bond": ("bonds",),
}
LABELS = {
    "link": "linka", "disabled": "vypnutý", "comment": "popis", "flaps": "výpadky linky",
    "rate": "rychlost", "duplex": "duplex", "poe": "PoE režim", "poe_status": "PoE stav", "loop": "smyčka",
    "pvid": "native VLAN", "tagged": "tagované VLAN", "stp_role": "STP role", "neighbor": "soused", "bond": "bond",
}
# more neighbours on a port = uplink/trunk: it sees the whole L2 domain (MNDP/LLDP), list changes are noise, not a reconnection
TRUNK_NEIGHBORS = 4
KEEP_SECTIONS = sorted({s for v in SOURCES.values() for s in v})


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _members(v: Any) -> list[str]:
    return [x for x in str(v or "").split(",") if x]


def snapshot(inv: dict) -> dict[str, dict[str, Any]]:
    """{port: {property: value}} for physical ports."""
    out: dict[str, dict[str, Any]] = {}
    for i in _rows(inv, "interfaces"):
        name = str(i.get("name") or "")
        if i.get("type") != "ether" or not PHYS_RE.match(name):
            continue
        out[name] = {"link": "up" if _true(i.get("running")) else "down",
                     "disabled": "ano" if _true(i.get("disabled")) else "ne",
                     "comment": str(i.get("comment") or ""),
                     "_link_downs": int(str(i.get("link-downs"))) if str(i.get("link-downs") or "").isdigit() else None}
    for m in _rows(inv, "ethernet_monitor"):
        p = out.get(str(m.get("name")))
        if p is not None:
            up = m.get("status") == "link-ok"
            p["rate"] = str(m.get("rate") or "") if up else ""
            p["duplex"] = ("full" if _true(m.get("full-duplex")) else "half") if up and m.get("full-duplex") is not None else ""
    for e in _rows(inv, "ethernet"):
        p = out.get(str(e.get("name")))
        if p is not None:
            p["poe"] = str(e.get("poe-out") or "")
            if e.get("loop-protect-status") is not None:
                p["loop"] = "ano" if e.get("loop-protect-status") == "disable" else "ne"
    for m in _rows(inv, "poe_monitor"):
        p = out.get(str(m.get("name")))
        if p is not None:
            p["poe_status"] = str(m.get("poe-out-status") or "")
    if "bridge_ports" in inv:
        for p in out.values():
            p["pvid"] = ""
        for bp in _rows(inv, "bridge_ports"):
            p = out.get(str(bp.get("interface")))
            if p is not None:
                p["pvid"] = str(bp.get("pvid") or "1")
    if "bridge_vlans" in inv:
        tagged: dict[str, list[str]] = {n: [] for n in out}
        for v in _rows(inv, "bridge_vlans"):
            if _true(v.get("disabled")):
                continue
            for m in _members(v.get("tagged")):
                if m in tagged:
                    tagged[m].append(str(v.get("vlan-ids")))
        for n, p in out.items():
            p["tagged"] = ",".join(sorted(tagged[n], key=lambda x: (len(x), x)))
    if "stp_ports" in inv:
        for p in out.values():
            p["stp_role"] = ""
        for s in _rows(inv, "stp_ports"):
            p = out.get(str(s.get("interface")))
            if p is not None:
                p["stp_role"] = str(s.get("role") or "")
    if "bonds" in inv:
        # bond member: the bond is in the bridge, not the port – VLAN and STP role belong to the bond; the port takes them over so a membership change
        # does not look like "native VLAN 1 → –, tagged → –, STP role → –"
        for p in out.values():
            p["bond"] = ""
        bridge_of = {str(bp.get("interface")): bp for bp in _rows(inv, "bridge_ports")}
        for b in _rows(inv, "bonds"):
            bname = str(b.get("name") or "")
            for m in _members(b.get("slaves")):
                p = out.get(m)
                if p is None:
                    continue
                p["bond"] = bname
                if "pvid" in p and bname in bridge_of:
                    p["pvid"] = str(bridge_of[bname].get("pvid") or "1")
                if "tagged" in p and "bridge_vlans" in inv:
                    p["tagged"] = ",".join(sorted((str(v.get("vlan-ids")) for v in _rows(inv, "bridge_vlans")
                                                   if not _true(v.get("disabled")) and bname in _members(v.get("tagged"))),
                                                  key=lambda x: (len(x), x)))
                if "stp_role" in p:
                    p["stp_role"] = next((str(x.get("role") or "") for x in _rows(inv, "stp_ports")
                                          if str(x.get("interface")) == bname), p["stp_role"])
    if "neighbors" in inv:
        neigh: dict[str, set[str]] = {n: set() for n in out}
        for n in _rows(inv, "neighbors"):
            for part in re.split(r"[,/]", str(n.get("interface") or "")):
                if part in neigh:
                    neigh[part].add(str(n.get("identity") or n.get("mac-address") or "?"))
        for n, p in out.items():
            p["neighbor"] = ", ".join(sorted(neigh[n]))
    return out


def diff(old_inv: dict, new_inv: dict) -> list[dict]:
    """Changes between two inventories: [{port, field, old, new}]."""
    if not old_inv or not new_inv:
        return []
    a, b = snapshot(old_inv), snapshot(new_inv)
    out = []
    for port in sorted(set(a) & set(b)):
        pa, pb = a[port], b[port]
        for field, secs in SOURCES.items():
            if not all(s in old_inv and s in new_inv for s in secs):
                continue
            if field == "flaps":
                # drops between inventories where the link ended in the same state (otherwise it is a "link" change)
                da, db = pa.get("_link_downs"), pb.get("_link_downs")
                if da is not None and db is not None and db > da and pa.get("link") == pb.get("link"):
                    out.append({"port": port, "field": "flaps", "old": None, "new": str(db - da)})
                continue
            va, vb = pa.get(field), pb.get(field)
            if va is None or vb is None or va == vb:
                continue
            if field == "neighbor" and min(len(_nlist(va)), len(_nlist(vb))) >= TRUNK_NEIGHBORS:
                continue
            out.append({"port": port, "field": field, "old": str(va)[:300], "new": str(vb)[:300]})
    return out


def describe(e: dict) -> str:
    f, old, new = e["field"], e.get("old"), e.get("new")
    if f == "link":
        return "linka nahoře" if new == "up" else "linka dole"
    if f == "flaps":
        return f"linka {new}× spadla a obnovila se"
    if f == "disabled":
        return "port vypnut" if new == "ano" else "port zapnut"
    if f == "loop":
        return "smyčka – loop protect port vypnul" if new == "ano" else "smyčka pominula, port znovu zapnut"
    if f == "bond":
        if not new:
            return _T(f"port vyjmut z bondu {old}")
        return f"port přesunut z bondu {old} do bondu {new}" if old else f"port přidán do bondu {new}"
    if f == "neighbor":
        a, b = _nlist(old), _nlist(new)
        if not b:
            return _T(f"soused odpojen ({_short(a)})") if len(a) == 1 else f"sousedé odpojeni ({_short(a)})"
        if not a:
            return f"připojen soused {b[0]}" if len(b) == 1 else f"port vidí {len(b)} sousedů ({_short(b)})"
        plus, minus = [x for x in b if x not in a], [x for x in a if x not in b]
        if len(a) == 1 and len(b) == 1:
            return f"připojen soused {b[0]} (dříve {a[0]})"
        if plus and minus:
            return f"přibyli sousedé {_short(plus)}, zmizeli {_short(minus)}"
        if plus:
            return f"přibyli sousedé {_short(plus)}"
        return f"zmizeli sousedé {_short(minus)}" if minus else "sousedé beze změny"
    return f"{LABELS.get(f, f)}: {old or '–'} → {new or '–'}"


def _nlist(v: Any) -> list[str]:
    return [x for x in str(v or "").split(", ") if x]


def _short(names: list[str], n: int = 3) -> str:
    return ", ".join(names[:n]) + (f" +{len(names) - n}" if len(names) > n else "")


def record(tx, tenant_id: Any, device_id: Any, old_inv: dict, new_inv: dict) -> int:
    events = diff(old_inv, new_inv)
    for e in events:
        tx.execute("""INSERT INTO port_event (tenant_id, device_id, port, field, old, new)
                      VALUES (%(t)s, %(d)s, %(p)s, %(f)s, %(o)s, %(n)s)""",
                   {"t": str(tenant_id), "d": str(device_id), "p": e["port"][:100], "f": e["field"],
                    "o": e["old"], "n": e["new"]})
    return len(events)


NEIGHBOR_BLINK = 30 * 60        # seconds


def quiet_neighbors(rows: list[dict]) -> list[dict]:
    """Leaves out neighbours that only "blinked": the neighbour list of a port changed and within half an hour was
    back as before, while the link of the port did not change in between. Discovery (MNDP/LLDP) records expire and
    come back between two inventories – on a network with discovery limited to one VLAN that makes hundreds of
    "neighbour gone / neighbour back" pairs a day that say nothing about the port. A neighbour that stays away longer,
    or changes together with the link, is kept. Rows: at, port, field, old, new (+ device_id); the order is kept."""
    by: dict[tuple, list[dict]] = {}
    for r in rows:
        if r["field"] in ("neighbor", "link", "flaps"):
            by.setdefault((str(r.get("device_id") or ""), r["port"]), []).append(r)
    drop: set[int] = set()
    for evs in by.values():
        evs.sort(key=lambda r: r["at"])
        open_: dict | None = None
        for r in evs:
            if r["field"] != "neighbor":
                open_ = None                # the link changed: what the neighbours did around it is real
                continue
            if (open_ is not None and set(_nlist(r["new"])) == set(_nlist(open_["old"]))
                    and (r["at"] - open_["at"]).total_seconds() <= NEIGHBOR_BLINK):
                drop.update((id(open_), id(r)))
                open_ = None
            else:
                open_ = r
    return [r for r in rows if id(r) not in drop]


def history(tx, device_id: Any, port: str | None = None, days: int = 30, limit: int = 300) -> list[dict]:
    rows = tx.fetchall(
        """SELECT at, port, field, old, new FROM port_event
           WHERE device_id = %(d)s AND (%(p)s::text IS NULL OR port = %(p)s)
             AND at >= now() - make_interval(days => %(days)s)
           ORDER BY at DESC, id DESC LIMIT %(l)s""",
        {"d": str(device_id), "p": port, "days": days, "l": limit})
    return [dict(r, text=describe(r)) for r in quiet_neighbors(rows)]


_PLAN_STATUS = {"draft": "čeká na schválení", "queued": "odesláno", "confirming": "čeká na potvrzení zařízením", "applied": "provedeno",
                "failed": "selhalo", "discarded": "zahozeno", "superseded": "nahrazeno novější změnou", "rolled_back": "vráceno zpět"}
_CMD = {"poe_cycle": "restart PoE (power-cycle)", "port_bounce": "restart portu"}


def actions(tx, device_id: Any, port: str, days: int = 7, limit: int = 100) -> list[dict]:
    """What people did with the port via the controller: setting changes (plans) and commands – who, when and how it ended."""
    p = {"d": str(device_id), "p": port, "days": days, "l": limit}
    out = []
    for r in tx.fetchall(
            """SELECT c.created_at AS at, c.summary, c.status::text AS status, u.email FROM config_plan c
               LEFT JOIN app_user u ON u.id = c.created_by
               WHERE c.device_id = %(d)s AND c.module = 'ports'
                 AND (c.changes->>'port' = %(p)s OR jsonb_exists(c.changes->'ports', %(p)s))
                 AND c.created_at >= now() - make_interval(days => %(days)s)
               ORDER BY c.created_at DESC LIMIT %(l)s""", p):
        out.append({"at": r["at"], "port": port, "field": "action", "old": None, "new": r["status"], "user": r["email"],
                    "text": f"{r['summary']} – {_PLAN_STATUS.get(r['status'], r['status'])}"})
    for r in tx.fetchall(
            """SELECT c.created_at AS at, c.kind, c.status::text AS status, u.email FROM device_command c
               LEFT JOIN app_user u ON u.id = c.created_by
               WHERE c.device_id = %(d)s AND c.kind IN ('poe_cycle', 'port_bounce') AND c.params->>'port' = %(p)s
                 AND c.created_at >= now() - make_interval(days => %(days)s)
               ORDER BY c.created_at DESC LIMIT %(l)s""", p):
        out.append({"at": r["at"], "port": port, "field": "action", "old": None, "new": r["status"], "user": r["email"],
                    "text": _CMD.get(r["kind"], r["kind"])})
    return out


# history field → row field in the port overview (porttools.site_ports)
_AT_FIELDS = ("link", "disabled", "rate", "poe_status", "pvid", "tagged", "stp_role", "comment", "neighbor")


def at(tx, site_id: Any, when: Any) -> dict:
    """Site port state at time `when` as a difference against the present.

    The history stores changes (old → new), not snapshots: the value at time T is the `old` of the first change that
    came after T; a field without a later change has today's value. Returns only fields that were different then, plus
    clients connected to ports then (from `client_session` and `client_move`)."""
    from . import timemachine

    p = {"s": str(site_id), "t": when, "f": ",".join(_AT_FIELDS)}
    ports: dict[str, dict[str, dict]] = {}
    for r in tx.fetchall(
            """SELECT DISTINCT ON (e.device_id, e.port, e.field) e.device_id, e.port, e.field, e.old
               FROM port_event e JOIN device d ON d.id = e.device_id
               WHERE d.site_id = %(s)s AND e.at > %(t)s AND e.field = ANY(string_to_array(%(f)s, ','))
               ORDER BY e.device_id, e.port, e.field, e.at ASC, e.id ASC""", p):
        v, f = r["old"], r["field"]
        row = ports.setdefault(str(r["device_id"]), {}).setdefault(r["port"], {})
        if f == "link":
            row["running"] = v == "up"
        elif f == "disabled":
            row["disabled"] = v == "ano"
        elif f == "pvid":
            row["pvid"] = int(v) if str(v or "").isdigit() else None
        elif f == "tagged":
            row["tagged"] = [int(x) if x.isdigit() else x for x in _members(v)]
        elif f == "neighbor":
            row["neighbor"] = (v or "").split(", ")[0] or None
        else:
            row[f] = v or None
    devs = {str(d["identity"] or d["serial"]): str(d["id"]) for d in tx.fetchall(
        "SELECT id, identity, serial FROM device WHERE site_id = %(s)s", p)}
    clients: dict[str, dict[str, list]] = {}
    for c in timemachine.sessions_at(tx, site_id, when):
        dev = str(c["device_id"]) if c["device_id"] else devs.get(str(c["device_name"]))
        port = c["port"] if c["device_id"] else c["s_port"]
        if not dev or not port or c["wifi"] or (c["ssid"] if c["device_id"] else c["s_ssid"]):
            continue
        clients.setdefault(dev, {}).setdefault(str(port), []).append(
            {"mac": c["mac"], "ip": c["ip"], "name": c["hostname"] or None, "hostname": c["hostname"]})
    first = tx.fetchone("""SELECT min(e.at) AS at FROM port_event e JOIN device d ON d.id = e.device_id WHERE d.site_id = %(s)s""", p)
    return {"at": when, "since": first["at"] if first else None, "ports": ports, "clients": clients}
