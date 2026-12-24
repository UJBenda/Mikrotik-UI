"""Manual changes: what somebody did on a device outside the controller, as records to decide.

A record is a row of `config_change` with `source = 'outside'` (changelog.py reads it from the device history):
who, from where, when and with which commands. This module adds what makes it traceable and closable:

- **backups** – the last backup from before the change and the first one after it are linked to the record and
  pinned (retention does not prune them while the record lives). When no backup after the change exists, one is
  requested right away.
- **decision** – written once, with who, when and a note; it cannot be changed or deleted from the interface.
  - On a *managed* device whose configuration differs from the intent, the difference is decided as a whole: every
    port or bond that an exception can describe is either **accepted** into the device intent (it then survives a
    reconcile and a clean rebuild) or **reverted**; whatever the intent cannot express can only be reverted. The
    revert is an ordinary reconcile plan (draft): it goes through approval, the dangerous-change gate and the
    safeguard like any other change. The controller cannot tell which record caused which difference, so the
    decision closes all open records of the device.
  - Otherwise (the change is outside the managed part, or the device is only monitored) the record can only be
    **acknowledged**. That protects nothing: a clean rebuild from the intent does not contain such a change –
    `lost()` lists them for the rebuild preview so they can be put back by hand.

The controller's own work is not a manual change, but the device may write it into its history under a human name:
a script the check-in runs acts as the owner of the check-in scheduler (whoever adopted the device). A change whose
whole time span falls into the controller's own command or plan on that device is therefore closed by the system as
`own` – still in the log, with the command it coincides with, but nothing to decide.
"""

from __future__ import annotations

from typing import Any

from . import changelog, inventory, portview, switchcfg, takeover
from .config import Settings
from .db import Database, Tx, tenant_scope
from .services import NotFound, ServiceError, _s, audit

KEEP_DAYS = changelog.KEEP_DAYS
NOTE_MAX = 500
_COLS = """c.id, c.device_id, c.at, c.actor, c.origin, c.summary, c.commands, c.n, c.backup_before, c.backup_after,
           c.decision, c.decided_at, c.note, c.detail, u.email AS decided_by"""


# --- backups around the change ---------------------------------------------------------------------------------

def _pin(tx: Tx, ids: list[Any]) -> None:
    for i in ids:
        if i is not None:
            tx.execute("""UPDATE device_backup SET pinned_until = greatest(coalesce(pinned_until, now()),
                              now() + make_interval(days => %(k)s)) WHERE id = %(i)s""", {"i": i, "k": KEEP_DAYS})


def _own(tx: Tx, p: dict) -> dict | None:
    """The controller's own command or plan on the device that covers the whole time span of the change."""
    c = tx.fetchone(
        """SELECT id, kind FROM device_command WHERE device_id = %(d)s AND sent_at IS NOT NULL
             AND to_timestamp(%(a)s::double precision) >= sent_at - make_interval(secs => 30)
             AND to_timestamp(%(b)s::double precision) <= coalesce(finished_at, sent_at + make_interval(mins => 10))
                                                           + make_interval(secs => 60)
           ORDER BY id DESC LIMIT 1""", p)
    if c:
        return {"command_id": c["id"], "kind": c["kind"]}
    pl = tx.fetchone(
        """SELECT id FROM config_plan WHERE device_id = %(d)s AND approved_at IS NOT NULL
             AND status::text IN ('queued', 'confirming', 'applied', 'failed', 'rolled_back')
             AND to_timestamp(%(a)s::double precision) >= approved_at - make_interval(mins => 1)
             AND to_timestamp(%(b)s::double precision) <= coalesce(finished_at, approved_at) + make_interval(mins => 10)
           ORDER BY id DESC LIMIT 1""", p)
    return {"plan_id": pl["id"]} if pl else None


def recorded(tx: Tx, device_id: Any, change_id: int, first_at: float, last_at: float) -> None:
    """A new change outside the controller: links the backup from before it and, if one exists already, the one from
    after it. Without a backup after the change one is requested (the worker takes it on its next round).
    A change that coincides with the controller's own command is closed as `own` instead."""
    p = {"d": str(device_id), "a": first_at, "b": last_at}
    own = _own(tx, p)
    if own:
        tx.execute("UPDATE config_change SET decision = 'own', decided_at = now(), detail = %(o)s WHERE id = %(i)s",
                   {"o": own, "i": change_id})
        return
    before = tx.fetchone("""SELECT id FROM device_backup WHERE device_id = %(d)s
                              AND taken_at < to_timestamp(%(a)s::double precision) ORDER BY id DESC LIMIT 1""", p)
    after = tx.fetchone("""SELECT id FROM device_backup WHERE device_id = %(d)s
                             AND taken_at >= to_timestamp(%(b)s::double precision) ORDER BY id LIMIT 1""", p)
    ids = [(before or {}).get("id"), (after or {}).get("id")]
    tx.execute("UPDATE config_change SET backup_before = %(x)s, backup_after = %(y)s WHERE id = %(i)s",
               {"x": ids[0], "y": ids[1], "i": change_id})
    _pin(tx, ids)
    if not after:
        tx.execute("UPDATE device SET backup_at = NULL WHERE id = %(d)s AND backup_enabled", p)


def backup_stored(tx: Tx, device_id: Any, backup_id: Any) -> None:
    """A backup was taken (or found identical to the last version `backup_id`): it is the "after" of the records
    that still wait for one."""
    if backup_id is None:
        return
    row = tx.fetchone(
        """WITH x AS (UPDATE config_change c SET backup_after = %(b)s
                      WHERE c.device_id = %(d)s AND c.source = 'outside' AND c.backup_after IS NULL
                        AND c.at <= (SELECT taken_at FROM device_backup WHERE id = %(b)s) RETURNING 1)
           SELECT count(*) AS n FROM x""", {"d": str(device_id), "b": backup_id})
    if row and row["n"]:
        _pin(tx, [backup_id])


# --- difference against the intent -------------------------------------------------------------------------------

def _busy(tx: Tx, device_id: Any) -> bool:
    """Our own plan in flight or applied after the last inventory – the inventory does not show it yet."""
    return bool(tx.fetchone(
        """SELECT 1 FROM config_plan p JOIN device x ON x.id = p.device_id
           WHERE p.device_id = %(d)s AND (p.status IN ('queued', 'confirming')
                 OR (p.status = 'applied' AND (x.inventory_at IS NULL OR p.finished_at > x.inventory_at)))
           LIMIT 1""", {"d": str(device_id)}))


def drift(tx: Tx, d: dict, inv: dict, ctl: dict | None) -> dict | None:
    """How a managed device differs from its intent, split for the decision:
    {changes: what a reconcile would do, accept: [{kind: port | bond, key, now, model}] – what an exception can take
    as it is, rest: what stays to revert even if everything in `accept` is accepted, danger}.
    None = cannot be judged now (not managed, no intent or inventory, obstacles in the model, own plan in flight)."""
    if d["managed_at"] is None or not inv or not d["site_id"] or _busy(tx, d["id"]):
        return None
    if d["role"] == "gateway" and not takeover.load_gateway(tx, d["site_id"], d["id"]):
        return None
    model, _di = takeover._model(tx, d, inv, ctl=ctl)
    if model is None or model["blockers"]:
        return None
    r = switchcfg.reconcile(inv, model, portview.recent_clients(tx, d["id"]))
    out: dict[str, Any] = {"changes": r["changes"], "accept": [], "rest": r["changes"], "danger": r["danger"]}
    if not r["changes"]:
        return out
    site_intent = takeover.load_intent(tx, d["site_id"]) or {}
    ports = {k: v for k, v in switchcfg.ports_as_is(inv, site_intent, model, every=True).items() if k in set(r["ports"])}
    bonds = switchcfg.bonds_as_is(inv, site_intent, model)
    if not ports and not bonds:
        return out
    try:
        _f, _b, _old, new = takeover._as_is_intent(tx, d["id"], d, inv, model, list(ports), list(bonds), every=True)
        model2, _di = takeover._model(tx, d, inv, dev_intent=new, ctl=ctl) if new else (None, {})
    except ServiceError:
        return out
    if model2 is None or model2["blockers"]:
        return out
    out["accept"] = ([{"kind": "bond", "key": k, "now": v["now"], "model": "zrušit"} for k, v in sorted(bonds.items())]
                     + [{"kind": "port", "key": k, "now": v["now"], "model": v["model"]}
                        for k, v in sorted(ports.items(), key=lambda kv: switchcfg._nat_key(kv[0]))])
    out["rest"] = switchcfg.reconcile(inv, model2)["changes"]
    return out


# --- records ---------------------------------------------------------------------------------------------------

def _row(r: dict) -> dict:
    return {"id": r["id"], "device_id": str(r["device_id"]), "at": changelog._iso(r["at"]), "who": r["actor"],
            "origin": r["origin"], "summary": r["summary"], "n": r["n"],
            "commands": r["commands"] if isinstance(r["commands"], list) else [],
            "backup_before": r["backup_before"], "backup_after": r["backup_after"], "decision": r["decision"],
            "decided_at": changelog._iso(r["decided_at"]) if r["decided_at"] else None,
            "decided_by": r["decided_by"], "note": r["note"], "detail": r["detail"] or {}}


def device_view(db: Database, settings: Settings, tenant_id: Any, device_id: Any) -> dict:
    """Device panel: open records, the last decided ones and – on a managed device – the difference to decide."""
    from .netsvc import device_view as ctl_view

    ctl = ctl_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        d = takeover._device(tx, device_id)
        rows = tx.fetchall(
            f"""SELECT {_COLS} FROM config_change c LEFT JOIN app_user u ON u.id = c.decided_by
                WHERE c.device_id = %(d)s AND c.source = 'outside'
                  AND (c.decision IS NULL OR c.decided_at > now() - make_interval(days => 30))
                ORDER BY c.at DESC LIMIT 60""", {"d": str(device_id)})
        dr = drift(tx, d, inventory.load(tx, device_id), ctl) if d["managed_at"] is not None else None
    items = [_row(r) for r in rows]
    return {"managed": d["managed_at"] is not None, "drift": dr if dr and dr["changes"] else None,
            "open": [i for i in items if not i["decision"]],
            "decided": [i for i in items if i["decision"] and i["decision"] != "own"][:10]}


def _note(v: Any) -> str:
    return " ".join(str(v or "").split())[:NOTE_MAX]


def decide(db: Database, settings: Settings, tenant_id: Any, device_id: Any, ports: Any, bonds: Any, note: Any,
           user_id: Any = None, ip: str | None = None) -> dict:
    """Decides the difference of a managed device against its intent: `ports` / `bonds` are accepted into the device
    intent as they are, everything else becomes a reconcile plan (draft) that returns it. Closes the open records."""
    from .netsvc import device_view as ctl_view

    ports = [str(x) for x in ports] if isinstance(ports, list) else []
    bonds = [str(x) for x in bonds] if isinstance(bonds, list) else []
    if len(ports) > 128 or len(bonds) > 16:
        raise ServiceError("příliš mnoho položek")
    ctl = ctl_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        d = takeover._device(tx, device_id)
        if d["managed_at"] is None:
            raise ServiceError("zařízení je jen sledované – změnu lze vzít pouze na vědomí")
        inv = inventory.load(tx, device_id)
        dr = drift(tx, d, inv, ctl)
        if dr is None:
            raise ServiceError("rozdíl proti záměru teď nejde vyhodnotit – počkej na novou inventuru zařízení")
        if not dr["changes"]:
            raise ServiceError("zařízení se od záměru neliší – není co rozhodovat")
        can = {(a["kind"], a["key"]) for a in dr["accept"]}
        bad = [x for x in ports if ("port", x) not in can] + [x for x in bonds if ("bond", x) not in can]
        if bad:
            raise ServiceError("tohle záměr neumí vyjádřit, lze to jen vrátit: " + ", ".join(bad))
        saved: dict = {}
        if ports or bonds:
            model, _di = takeover._model(tx, d, inv, ctl=ctl)
            saved = takeover._merge_as_is(tx, tenant_id, device_id, d, inv, model, ports, user_id, ip, "manual", bonds,
                                          every=True)
    res = takeover.generate_switch_plans(db, settings, tenant_id, d["site_id"], user_id, ip, auto=False,
                                         only={str(device_id)})
    item = next((o for o in res if o["device_id"] == str(device_id)), {})
    plan_id = item.get("plan_id")
    if not saved and not plan_id:
        raise ServiceError("vrácení nejde připravit: " + str(item.get("reason") or "sladění nic nezmění"))
    decision = "mixed" if saved and plan_id else "accepted" if saved else "reverted"
    detail = {"accepted": sorted(saved, key=switchcfg._nat_key), "reverted": item.get("changes") or [],
              "plan_id": plan_id}
    with tenant_scope(db, tenant_id) as tx:
        n = _close(tx, "c.device_id = %(x)s", device_id, decision, _note(note), detail, user_id)
        audit(tx, "manual.decide", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              after={"decision": decision, **detail, "records": n, "note": _note(note)}, ip=ip)
    return {"decision": decision, **detail, "danger": item.get("danger") or [], "records": n,
            "blocked": item.get("reason") if not plan_id and item.get("result") == "blocked" else None,
            "site_id": str(d["site_id"])}


def _close(tx: Tx, where: str, x: Any, decision: str, note: str, detail: dict | None, user_id: Any) -> int:
    row = tx.fetchone(
        f"""WITH x AS (UPDATE config_change c SET decision = %(dc)s, decided_at = now(), decided_by = %(u)s,
                              note = %(n)s, detail = %(dt)s
                       WHERE {where} AND c.source = 'outside' AND c.decision IS NULL RETURNING 1)
            SELECT count(*) AS n FROM x""",
        {"x": str(x), "dc": decision, "u": _s(user_id), "n": note, "dt": detail})
    return int(row["n"]) if row else 0


def ack(db: Database, settings: Settings, tenant_id: Any, change_id: int, note: Any, user_id: Any = None,
        ip: str | None = None) -> dict:
    """Acknowledges a record. Refused while the managed device differs from its intent – that has to be decided."""
    from .netsvc import device_view as ctl_view

    ctl = ctl_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("SELECT id, device_id, decision FROM config_change WHERE id = %(i)s AND source = 'outside'",
                        {"i": int(change_id)})
        if not r:
            raise NotFound("záznam neexistuje")
        if r["decision"]:
            raise ServiceError("o záznamu už bylo rozhodnuto")
        d = takeover._device(tx, r["device_id"])
        dr = drift(tx, d, inventory.load(tx, r["device_id"]), ctl) if d["managed_at"] is not None else None
        if dr and dr["changes"]:
            raise ServiceError("zařízení se liší od záměru – rozhodni, co se změnou (přijmout, nebo vrátit)")
        _close(tx, "c.id = %(x)s::bigint", change_id, "ack", _note(note), None, user_id)
        audit(tx, "manual.ack", tenant_id=tenant_id, user_id=user_id, target=f"device:{r['device_id']}",
              after={"change_id": int(change_id), "note": _note(note)}, ip=ip)
    return {"ok": True}


def log(tx: Tx, days: int = 30, who: str = "", device: str = "", state: str = "", q: str = "",
        limit: int = 500) -> dict:
    """All manual changes of the tenant from the newest, for searching: who, device, period, open / decided, text."""
    p: dict[str, Any] = {"n": int(days) if days else KEEP_DAYS, "l": limit}
    where = ["c.source = 'outside'", "c.at > now() - make_interval(days => %(n)s)"]
    if who:
        where.append("c.actor = %(w)s")
        p["w"] = who[:80]
    if device:
        where.append("c.device_id = %(dv)s")
        p["dv"] = device
    if state in ("open", "decided"):
        where.append("c.decision IS NULL" if state == "open" else "c.decision IS NOT NULL")
    rows = tx.fetchall(
        f"""SELECT {_COLS}, coalesce(nullif(d.identity, ''), d.serial) AS device, s.name AS site,
                   d.managed_at IS NOT NULL AS managed, pl.status::text AS plan_status
            FROM config_change c JOIN device d ON d.id = c.device_id LEFT JOIN site s ON s.id = d.site_id
            LEFT JOIN app_user u ON u.id = c.decided_by
            LEFT JOIN config_plan pl ON pl.id = (c.detail->>'plan_id')::bigint
            WHERE {' AND '.join(where)} ORDER BY c.at DESC LIMIT %(l)s""", p)
    items = [{**_row(r), "device": r["device"], "site": r["site"], "managed": r["managed"],
              "plan_status": r["plan_status"]} for r in rows]
    needle = q.strip().lower()
    if needle:
        items = [i for i in items if needle in " ".join(
            [i["summary"], i["who"], i["origin"], i["device"], i["note"]] + [c.get("text", "") for c in i["commands"]]).lower()]
    opts = tx.fetchall(
        """SELECT DISTINCT c.actor, c.device_id, coalesce(nullif(d.identity, ''), d.serial) AS device
           FROM config_change c JOIN device d ON d.id = c.device_id
           WHERE c.source = 'outside' AND c.at > now() - make_interval(days => %(k)s)""", {"k": KEEP_DAYS})
    n_open = tx.fetchone("SELECT count(*) AS n FROM config_change WHERE source = 'outside' AND decision IS NULL")
    return {"items": items, "open": int(n_open["n"]), "keep_days": KEEP_DAYS,
            "who": sorted({o["actor"] for o in opts}),
            "devices": sorted({(str(o["device_id"]), o["device"]) for o in opts}, key=lambda x: x[1].lower())}


def lost(tx: Tx, device_id: Any, since: Any, limit: int = 20) -> list[dict]:
    """Manual changes a clean configuration built from the intent will not contain: everything that was not accepted
    into the intent or reverted (`since` = when the device became managed; a monitored device: the last 30 days)."""
    rows = tx.fetchall(
        f"""SELECT {_COLS} FROM config_change c LEFT JOIN app_user u ON u.id = c.decided_by
            WHERE c.device_id = %(d)s AND c.source = 'outside' AND (c.decision IS NULL OR c.decision = 'ack')
              AND c.at > coalesce(%(s)s::timestamptz, now() - make_interval(days => 30))
            ORDER BY c.at DESC LIMIT %(l)s""", {"d": str(device_id), "s": since, "l": limit})
    return [_row(r) for r in rows]
