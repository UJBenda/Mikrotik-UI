"""How often the controller reads data from devices and what it costs them.

Two intervals per site:

- **traffic** (`site.poll_traffic_s`) – a light query only for interface counters (`/interface`), which feed the
  traffic charts and the rankings in the overview,
- **inventory** (`site.poll_inventory_min`) – everything else (ports, clients, neighbours, STP…).

The default is 5 minutes for both; traffic is then read with the inventory and no extra query is made. Traffic is
read separately only where its interval is shorter than the inventory interval.

Load is watched per device: how long the last read took (`traffic_ms`, `inventory_ms`) and the CPU load from the
check-in. A device that is busy or answers slowly is dropped from the more frequent reading for a quarter of an hour
(`traffic_slow_until`) – it keeps being read with the inventory. So the controller does not add load to a device
that cannot keep up.
"""

from __future__ import annotations

from typing import Any

from .db import Database, Tx, tenant_scope
from .services import NotFound, ServiceError, audit

TRAFFIC_CHOICES = (30, 60, 120, 300, 600)          # seconds
INVENTORY_CHOICES = (2, 5, 10, 15, 30)             # minuty
TRAFFIC_PROPLIST = "name,type,running,dynamic,rx-byte,tx-byte,rx-error,tx-error,rx-drop,tx-drop,link-downs"
SLOW_CPU = 90               # % – CPU load from the check-in above which the more frequent reading is turned off
SLOW_SHARE = 0.25           # a read may take at most a quarter of the interval
SLOW_FOR_MIN = 15
CPU_FRESH_MIN = 3

# devices whose traffic should be read separately (condition over the device table)
DUE = f"""site_id IS NOT NULL
  AND (SELECT s.poll_traffic_s < s.poll_inventory_min * 60 FROM site s WHERE s.id = device.site_id)
  AND (traffic_slow_until IS NULL OR traffic_slow_until < now())
  AND greatest(coalesce(traffic_at, '-infinity'), coalesce(inventory_at, '-infinity'))
      < now() - make_interval(secs => (SELECT s.poll_traffic_s FROM site s WHERE s.id = device.site_id) - 2)"""


def slow_reason(ms: int, interval_s: int, cpu: Any) -> str | None:
    """Why to drop the device from the more frequent reading (None = it keeps up)."""
    try:
        c = int(str(cpu))
    except (TypeError, ValueError):
        c = None
    if c is not None and c >= SLOW_CPU:
        return f"procesor zařízení je na {c} %"
    if ms > interval_s * 1000 * SLOW_SHARE:
        return f"čtení trvalo {ms / 1000:.1f} s při intervalu {interval_s} s"
    return None


def store_traffic(db: Database, tenant_id: Any, device_id: Any, rows: Any, ms: int) -> str | None:
    """Stores counter samples from the light read. Returns the reason if it dropped the device from the more frequent reading."""
    from .inventory import insert_samples, interface_samples

    with tenant_scope(db, tenant_id) as tx:
        insert_samples(tx, tenant_id, device_id, interface_samples({"interfaces": rows if isinstance(rows, list) else []}))
        d = tx.fetchone(
            f"""SELECT s.poll_traffic_s AS every,
                       CASE WHEN d.last_checkin_at > now() - interval '{CPU_FRESH_MIN} minutes' THEN d.last_status->>'cpu' END AS cpu
                FROM device d JOIN site s ON s.id = d.site_id WHERE d.id = %(d)s""", {"d": str(device_id)})
        why = slow_reason(ms, int(d["every"]), d["cpu"]) if d else None
        tx.execute(
            """UPDATE device SET traffic_at = now(), traffic_ms = %(ms)s,
                   traffic_slow_until = CASE WHEN %(why)s::text IS NOT NULL THEN now() + make_interval(mins => %(m)s) ELSE traffic_slow_until END,
                   traffic_slow_why = CASE WHEN %(why)s::text IS NOT NULL THEN %(why)s::text ELSE traffic_slow_why END
               WHERE id = %(d)s""", {"d": str(device_id), "ms": int(ms), "why": why, "m": SLOW_FOR_MIN})
        return why


def store_traffic_error(db: Database, tenant_id: Any, device_id: Any) -> None:
    """Failed read: the next attempt only after a full interval, not in the next round."""
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("UPDATE device SET traffic_at = now(), traffic_ms = NULL WHERE id = %(d)s", {"d": str(device_id)})


def note_inventory(db: Database, tenant_id: Any, device_id: Any, ms: int) -> None:
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("UPDATE device SET inventory_ms = %(ms)s WHERE id = %(d)s", {"d": str(device_id), "ms": int(ms)})


def site_view(tx: Tx, site_id: Any) -> dict:
    s = tx.fetchone("SELECT poll_traffic_s, poll_inventory_min FROM site WHERE id = %(s)s", {"s": str(site_id)})
    if not s:
        raise NotFound("lokalita neexistuje")
    separate = s["poll_traffic_s"] < s["poll_inventory_min"] * 60
    devs = tx.fetchall(
        f"""SELECT id, coalesce(nullif(identity, ''), serial) AS name, model, traffic_ms, inventory_ms,
                   (traffic_slow_until > now()) AS slowed, traffic_slow_why AS why, traffic_slow_until AS slow_until,
                   CASE WHEN last_checkin_at > now() - interval '{CPU_FRESH_MIN} minutes' THEN last_status->>'cpu' END AS cpu
            FROM device WHERE site_id = %(s)s AND state = 'adopted' ORDER BY 2""", {"s": str(site_id)})
    out = []
    for d in devs:
        cpu = int(d["cpu"]) if str(d["cpu"] or "").isdigit() else None
        slowed = bool(d["slowed"]) and separate
        out.append({"id": str(d["id"]), "name": d["name"], "model": d["model"], "cpu": cpu,
                    "traffic_ms": d["traffic_ms"] if separate else None, "inventory_ms": d["inventory_ms"],
                    "slowed": slowed, "why": d["why"] if slowed else None,
                    "slow_until": d["slow_until"].isoformat() if slowed and d["slow_until"] else None})
    n = len(out)
    per_hour = n * 60 // s["poll_inventory_min"] + (n * 3600 // s["poll_traffic_s"] if separate else 0)
    return {"traffic_s": s["poll_traffic_s"], "inventory_min": s["poll_inventory_min"], "separate": separate,
            "traffic_choices": list(TRAFFIC_CHOICES), "inventory_choices": list(INVENTORY_CHOICES),
            "reads_per_hour": per_hour, "devices": out}


def set_site(db: Database, tenant_id: Any, site_id: Any, traffic_s: Any, inventory_min: Any, user_id: Any = None,
             ip: str | None = None) -> dict:
    if traffic_s not in TRAFFIC_CHOICES or isinstance(traffic_s, bool):
        raise ServiceError(f"interval čtení provozu musí být jedna z hodnot {', '.join(map(str, TRAFFIC_CHOICES))} s")
    if inventory_min not in INVENTORY_CHOICES or isinstance(inventory_min, bool):
        raise ServiceError(f"interval inventury musí být jedna z hodnot {', '.join(map(str, INVENTORY_CHOICES))} min")
    with tenant_scope(db, tenant_id) as tx:
        old = tx.fetchone("SELECT poll_traffic_s, poll_inventory_min FROM site WHERE id = %(s)s FOR UPDATE", {"s": str(site_id)})
        if not old:
            raise NotFound("lokalita neexistuje")
        tx.execute("UPDATE site SET poll_traffic_s = %(t)s, poll_inventory_min = %(i)s WHERE id = %(s)s",
                   {"t": traffic_s, "i": inventory_min, "s": str(site_id)})
        # a new setting = a new chance even for devices that were dropped from the more frequent reading
        tx.execute("UPDATE device SET traffic_slow_until = NULL, traffic_slow_why = NULL WHERE site_id = %(s)s", {"s": str(site_id)})
        audit(tx, "site.polling", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"traffic_s": old["poll_traffic_s"], "inventory_min": old["poll_inventory_min"]},
              after={"traffic_s": traffic_s, "inventory_min": inventory_min}, ip=ip)
        return site_view(tx, site_id)
