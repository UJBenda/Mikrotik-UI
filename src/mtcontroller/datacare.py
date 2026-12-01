"""Čištění dat lokality z rozhraní: kolik čeho v databázi je a smazání záznamů starších než zvolená doba.

Druhy dat (`TYPES`) jsou provozní záznamy, které controller sbírá sám a umí je nasbírat znovu. Nejde smazat
konfigurace, zálohy ani **audit** – ten je záznamem o tom, kdo co udělal, včetně samotného čištění.
Každé smazání se do auditu zapíše (druh, stáří, počet řádků).
"""

from __future__ import annotations

from typing import Any

from .db import Database, Tx, tenant_scope
from .services import NotFound, ServiceError, audit

# druh → [(tabulka, sloupec času, vazba na lokalitu, další podmínka)]
#   vazba: "site" = tabulka má site_id; "device" = přes device.site_id; "ext" = přes ext_device.site_id
TYPES: dict[str, list[tuple[str, str, str, str]]] = {
    "flow": [("flow_hourly", "hour", "site", ""), ("flow_5min", "at", "site", ""), ("flow_finding", "last_at", "site", ""),
             ("dns_seen", "seen_at", "site", "")],
    "port_samples": [("interface_sample", "at", "device", ""), ("interface_hourly", "hour", "device", "")],
    "device_log": [("device_log", "at", "device", "")],
    "port_events": [("port_event", "at", "device", "")],
    "config_change": [("config_change", "at", "device", "")],
    "alerts": [("alert", "resolved_at", "device", "t.resolved_at IS NOT NULL")],
    "ext_samples": [("ext_sample", "at", "ext", "")],
}
_JOIN = {"site": "t.site_id = %(s)s",
         "device": "t.device_id IN (SELECT id FROM device WHERE site_id = %(s)s)",
         "ext": "t.ext_id IN (SELECT id FROM ext_device WHERE site_id = %(s)s)"}
MAX_DAYS = 3650


def _where(link: str, extra: str) -> str:
    return _JOIN[link] + (f" AND {extra}" if extra else "")


def overview(tx: Tx, site_id: Any) -> list[dict]:
    """[{type, rows, oldest}] pro lokalitu – počet řádků a nejstarší záznam každého druhu."""
    if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
        raise NotFound("lokalita neexistuje")
    out = []
    for kind, tables in TYPES.items():
        rows, oldest = 0, None
        for table, col, link, extra in tables:
            r = tx.fetchone(f"SELECT count(*) AS n, min(t.{col}) AS oldest FROM {table} t WHERE {_where(link, extra)}",
                            {"s": str(site_id)})
            rows += int(r["n"])
            if r["oldest"] and (oldest is None or r["oldest"] < oldest):
                oldest = r["oldest"]
        out.append({"type": kind, "rows": rows, "oldest": oldest})
    return out


def purge(db: Database, tenant_id: Any, site_id: Any, kind: Any, older_than_days: Any, user_id: Any = None,
          ip: str | None = None) -> dict:
    """Smaže záznamy druhu `kind` starší než `older_than_days` dní (0 = všechny). Vrací {type, deleted}."""
    if kind not in TYPES:
        raise ServiceError("neznámý druh dat")
    if not isinstance(older_than_days, int) or isinstance(older_than_days, bool) or not 0 <= older_than_days <= MAX_DAYS:
        raise ServiceError(f"stáří zadej v celých dnech, 0–{MAX_DAYS}")
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        deleted = 0
        for table, col, link, extra in TYPES[kind]:
            r = tx.fetchone(
                f"""WITH d AS (DELETE FROM {table} t WHERE {_where(link, extra)}
                                 AND t.{col} < now() - make_interval(days => %(n)s::int) RETURNING 1)
                    SELECT count(*) AS n FROM d""", {"s": str(site_id), "n": older_than_days})
            deleted += int(r["n"])
        audit(tx, "site.data_purge", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"type": kind, "older_than_days": older_than_days, "deleted": deleted}, ip=ip)
        return {"type": kind, "deleted": deleted}
