"""SNMP templates: what is read from a given vendor and model.

Template = vendor, model, version and contents: whether to read ports (IF-MIB) and a list of values (OID,
description, unit, multiplier, alert limits). Templates are shared by all customers; only the operator
(superadmin) changes them, every content change bumps the version and is audited. A third-party device (extdev,
kind `snmp`) picks a template when added and always reads by its current version.
"""

from __future__ import annotations

from typing import Any

from . import snmp
from .db import Database, operator_scope
from .services import NotFound, ServiceError, audit

MAX_ITEMS = 40
_COLS = "id, vendor, model, version, match_oid, ports, items, builtin, updated_at"


def _num(v: Any, what: str) -> float | None:
    if v is None or v == "":
        return None
    try:
        f = float(str(v).replace(",", "."))
    except ValueError:
        raise ServiceError(f"{what} musí být číslo") from None
    if f != f or f in (float("inf"), float("-inf")):
        raise ServiceError(f"{what} musí být číslo")
    return f


def clean(data: dict) -> dict:
    """Validates and normalizes the template contents from the form."""
    vendor, model = str(data.get("vendor") or "").strip(), str(data.get("model") or "").strip()
    if not vendor or not model or len(vendor) > 60 or len(model) > 60:
        raise ServiceError("vyplň výrobce a model (nejvýš 60 znaků)")
    match = str(data.get("match_oid") or "").strip().lstrip(".") or None
    if match:
        try:
            match = snmp.clean_oid(match)
        except snmp.SnmpError:
            raise ServiceError("sysObjectID pro rozpoznání musí být OID (např. 1.3.6.1.4.1.14988)") from None
    raw = data.get("items") or []
    if not isinstance(raw, list) or len(raw) > MAX_ITEMS:
        raise ServiceError(f"šablona může mít nejvýš {MAX_ITEMS} hodnot")
    items, seen = [], set()
    for i, it in enumerate(raw, 1):
        if not isinstance(it, dict):
            raise ServiceError("neplatná položka šablony")
        label = str(it.get("label") or "").strip()
        if not label or len(label) > 40:
            raise ServiceError(f"hodnota {i}: vyplň popis (nejvýš 40 znaků)")
        try:
            oid = snmp.clean_oid(it.get("oid"))
        except snmp.SnmpError:
            raise ServiceError(f"hodnota {i} ({label}): neplatné OID") from None
        if oid in seen:
            raise ServiceError(f"hodnota {i} ({label}): tohle OID už v šabloně je")
        seen.add(oid)
        unit = str(it.get("unit") or "").strip()
        if len(unit) > 10:
            raise ServiceError(f"hodnota {i} ({label}): jednotka nejvýš 10 znaků")
        scale = _num(it.get("scale"), f"hodnota {i} ({label}): násobitel")
        lo, hi = _num(it.get("min"), f"hodnota {i} ({label}): dolní mez"), _num(it.get("max"), f"hodnota {i} ({label}): horní mez")
        if scale == 0:
            raise ServiceError(f"hodnota {i} ({label}): násobitel nesmí být nula")
        if lo is not None and hi is not None and lo > hi:
            raise ServiceError(f"hodnota {i} ({label}): dolní mez je větší než horní")
        items.append({"label": label, "oid": oid, "unit": unit, "scale": 1 if scale is None else scale, "min": lo, "max": hi})
    ports = bool(data.get("ports", True))
    if not ports and not items:
        raise ServiceError("šablona bez portů i bez hodnot by nic nečetla")
    return {"vendor": vendor, "model": model, "match_oid": match, "ports": ports, "items": items}


def _view(r: dict) -> dict:
    return {"id": str(r["id"]), "vendor": r["vendor"], "model": r["model"], "version": r["version"], "match_oid": r["match_oid"],
            "ports": r["ports"], "items": r["items"] or [], "builtin": r["builtin"], "updated_at": r["updated_at"],
            "used": r.get("used", 0)}


def listing(db: Database) -> list[dict]:
    with operator_scope(db) as tx:
        rows = tx.fetchall(f"""SELECT {_COLS}, (SELECT count(*) FROM ext_device e WHERE e.template_id = t.id) AS used
                               FROM snmp_template t ORDER BY lower(vendor), lower(model)""")
    return [_view(r) for r in rows]


def get(tx: Any, template_id: Any) -> dict | None:
    r = tx.fetchone(f"SELECT {_COLS} FROM snmp_template t WHERE id = %(i)s", {"i": str(template_id)})
    return _view(r) if r else None


def suggest(templates: list[dict], object_id: str) -> str | None:
    """The template whose `match_oid` best (longest prefix) matches the device's sysObjectID."""
    best = None
    for t in templates:
        m = t.get("match_oid")
        if m and (object_id == m or object_id.startswith(m + ".")) and (best is None or len(m) > len(best["match_oid"])):
            best = t
    return best["id"] if best else None


def create(db: Database, data: dict, *, user_id: Any = None, ip: str | None = None) -> dict:
    c = clean(data)
    with operator_scope(db) as tx:
        if tx.fetchone("SELECT 1 FROM snmp_template WHERE lower(vendor) = lower(%(v)s) AND lower(model) = lower(%(m)s)",
                       {"v": c["vendor"], "m": c["model"]}):
            raise ServiceError("šablona pro tenhle výrobce a model už existuje")
        r = tx.fetchone(
            f"""INSERT INTO snmp_template (vendor, model, match_oid, ports, items, updated_by)
                VALUES (%(v)s, %(m)s, %(o)s, %(p)s, %(i)s, %(u)s) RETURNING {_COLS}""",
            {"v": c["vendor"], "m": c["model"], "o": c["match_oid"], "p": c["ports"], "i": c["items"],
             "u": str(user_id) if user_id else None})
        audit(tx, "snmptpl.create", user_id=user_id, target=f"snmptpl:{r['id']}",
              after={"vendor": c["vendor"], "model": c["model"], "version": 1, "items": len(c["items"])}, ip=ip)
    return _view(r)


def update(db: Database, template_id: Any, data: dict, *, user_id: Any = None, ip: str | None = None) -> dict:
    c = clean(data)
    with operator_scope(db) as tx:
        old = tx.fetchone(f"SELECT {_COLS} FROM snmp_template t WHERE id = %(i)s FOR UPDATE", {"i": str(template_id)})
        if not old:
            raise NotFound("šablona neexistuje")
        if tx.fetchone("""SELECT 1 FROM snmp_template WHERE lower(vendor) = lower(%(v)s) AND lower(model) = lower(%(m)s)
                          AND id <> %(i)s""", {"v": c["vendor"], "m": c["model"], "i": str(template_id)}):
            raise ServiceError("šablona pro tenhle výrobce a model už existuje")
        same = (old["ports"] == c["ports"] and (old["items"] or []) == c["items"] and old["match_oid"] == c["match_oid"])
        r = tx.fetchone(
            f"""UPDATE snmp_template SET vendor = %(v)s, model = %(m)s, match_oid = %(o)s, ports = %(p)s, items = %(it)s,
                       version = version + %(bump)s, builtin = false, updated_at = now(), updated_by = %(u)s
                WHERE id = %(i)s RETURNING {_COLS}""",
            {"v": c["vendor"], "m": c["model"], "o": c["match_oid"], "p": c["ports"], "it": c["items"], "bump": 0 if same else 1,
             "u": str(user_id) if user_id else None, "i": str(template_id)})
        audit(tx, "snmptpl.update", user_id=user_id, target=f"snmptpl:{template_id}",
              before={"vendor": old["vendor"], "model": old["model"], "version": old["version"], "items": len(old["items"] or [])},
              after={"vendor": c["vendor"], "model": c["model"], "version": r["version"], "items": len(c["items"])}, ip=ip)
    return _view(r)


def delete(db: Database, template_id: Any, *, user_id: Any = None, ip: str | None = None) -> None:
    with operator_scope(db) as tx:
        n = tx.fetchone("SELECT count(*) AS n FROM ext_device WHERE template_id = %(i)s", {"i": str(template_id)})["n"]
        if n:
            raise ServiceError(f"šablonu používá {n} zařízení – nejdřív jim vyber jinou")
        r = tx.fetchone("DELETE FROM snmp_template WHERE id = %(i)s RETURNING vendor, model, version", {"i": str(template_id)})
        if not r:
            raise NotFound("šablona neexistuje")
        audit(tx, "snmptpl.delete", user_id=user_id, target=f"snmptpl:{template_id}",
              before={"vendor": r["vendor"], "model": r["model"], "version": r["version"]}, ip=ip)
