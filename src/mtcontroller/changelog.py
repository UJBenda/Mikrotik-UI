"""Device configuration change history: who, when, from where and with which commands.

Three sources combined into one list in the overview:

- **controller** – change plans (`config_plan`: applied, failed, reverted); who approved them and the script that
  was sent. A plan without a human (automatic apply) is "automation".
- **outside the controller** – the device's `/system/history`, read at every inventory (also for monitored devices):
  action, RouterOS user, time and redo/undo commands if the RouterOS version returns them. New items are recognized
  by the growing `.id` (cursor in the inventory section `history_cursor`); the history is only in the device memory
  and a restart erases it, so it is read at every inventory. Where the change came from (WinBox, SSH, address) is
  filled in from the device logs if it sends them to the controller (lines "… changed by winbox:admin@address").
- **backup comparison** – when the history was not enough (restart before the inventory): the backup differs and the
  controller does not know about the change. The name is then missing.

Password and key values in the commands are replaced by `***` before storing.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from .db import Tx

FIRST_DAYS = 7              # first read: only items from the last week
GROUP_GAP_S = 300           # items of the same user within 5 minutes of each other = one change
GROUP_MAX = 40
KEEP_DAYS = 400
MAX_COMMANDS = 200
PLAN_STATES = ("applied", "failed", "rolled_back", "confirming")
_SECRET = re.compile(r'((?:[\w-]*(?:password|passphrase|secret|private-key|psk|pre-shared-key|authentication-key|community)|key)=)("[^"]*"|\S+)', re.I)
_BY = re.compile(r"\b(?:added|changed|removed|moved) by (\S+)")
_HOW = (("mac-winbox", "MAC WinBox"), ("winbox", "WinBox"), ("ssh", "SSH"), ("telnet", "Telnet"), ("rest", "REST API"),
        ("web", "WebFig"), ("api", "API"), ("console", "konzole"), ("local", "konzole"), ("serial", "konzole"))
_FORMATS = ("%Y-%m-%d %H:%M:%S", "%b/%d/%Y %H:%M:%S")


def redact(text: Any) -> str:
    return _SECRET.sub(r"\1***", str(text or ""))


def _when(v: Any) -> dt.datetime | None:
    s = str(v or "").strip()
    for f in _FORMATS:
        try:
            return dt.datetime.strptime(s, f)
        except ValueError:
            continue
    return None


def parse_history(rows: Any, clock: Any, now: float, api_user: str | None = None) -> list[dict]:
    """/system/history → [{rid, at, by, action, redo, undo, mtc}] from the oldest. The item time is in the device's local
    time; it is converted by the difference against the device clock (`/system/clock`), so neither the time zone nor a
    wrongly set clock matters. Without a readable time the moment of reading is taken."""
    clock = clock if isinstance(clock, dict) else {}
    dev_now = _when(f"{clock.get('date') or ''} {clock.get('time') or ''}")
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        try:
            rid = int(str(r.get(".id") or "").lstrip("*"), 16)
        except ValueError:
            continue
        t, at = _when(r.get("time")), now
        if t is not None and dev_now is not None:
            at = min(now, max(now - KEEP_DAYS * 86400, now - (dev_now - t).total_seconds()))
        by = str(r.get("by") or "").strip()[:80]
        out.append({"rid": rid, "at": at, "by": by, "action": str(r.get("action") or "").strip()[:200],
                    "redo": redact(r.get("redo")).strip()[:1000], "undo": redact(r.get("undo")).strip()[:1000],
                    "mtc": bool(api_user) and by == api_user})
    return sorted(out, key=lambda e: e["rid"])


def fresh(entries: list[dict], last: int | None, now: float) -> list[dict]:
    """Items the controller has not seen yet. A highest `.id` lower than last time = the device restarted
    and the history started again – everything is new."""
    if not entries:
        return []
    if last is None:
        return [e for e in entries if e["at"] > now - FIRST_DAYS * 86400][-100:]
    if entries[-1]["rid"] < last:
        return entries
    return [e for e in entries if e["rid"] > last]


def group(entries: list[dict]) -> list[list[dict]]:
    out: list[list[dict]] = []
    for e in entries:
        g = out[-1] if out else None
        if g and g[-1]["by"] == e["by"] and e["at"] - g[-1]["at"] <= GROUP_GAP_S and len(g) < GROUP_MAX:
            g.append(e)
        else:
            out.append([e])
    return out


def origin_of(via: str) -> tuple[str, str]:
    """'winbox-3.41/tcp-msg(winbox):admin@192.168.93.20' → ('admin', 'WinBox · 192.168.93.20'); 'admin' → ('admin', '')."""
    via = via.strip().rstrip(",")
    how, _, rest = via.rpartition(":") if ":" in via.split("@")[0] else ("", "", via)
    user, _, addr = rest.partition("@")
    addr = addr.split("/")[0].strip("()")
    label = next((name for key, name in _HOW if key in how.lower()), how[:30])
    return user, " · ".join(x for x in (label, addr) if x)


def _origin(tx: Tx, device_id: Any, user: str, a: float, b: float) -> str:
    """Where the change came from – from the device log around the change time (only if the device sends logs)."""
    rows = tx.fetchall(
        """SELECT message FROM device_log WHERE device_id = %(d)s
             AND at BETWEEN to_timestamp(%(a)s::double precision) AND to_timestamp(%(b)s::double precision)
             AND message LIKE %(l)s ORDER BY id LIMIT 200""",
        {"d": str(device_id), "a": a - 180, "b": b + 180, "l": "% by %"})
    for r in rows:
        m = _BY.search(str(r["message"]))
        if m:
            who, where = origin_of(m.group(1))
            if who == user and where:
                return where[:120]
    return ""


def _summary(g: list[dict]) -> str:
    acts: list[str] = []
    for e in g:
        if e["action"] and e["action"] not in acts:
            acts.append(e["action"])
    text = ", ".join(acts[:3]) or "změna konfigurace"
    return (text + (f" a další {len(acts) - 3}" if len(acts) > 3 else ""))[:500]


def _commands(g: list[dict]) -> list[dict]:
    out: list[dict] = []
    for e in g:
        if e["undo"]:
            out.append({"op": "-", "text": e["undo"]})
        if e["redo"]:
            out.append({"op": "+", "text": e["redo"]})
        if not e["undo"] and not e["redo"]:
            out.append({"op": " ", "text": e["action"]})
    return out[:MAX_COMMANDS]


def record(tx: Tx, tenant_id: Any, device_id: Any, rows: Any, clock: Any, cursor: Any, now: float,
           api_user: str | None = None) -> dict:
    """Writes the device's new history items as changes and returns the new cursor (section `history_cursor`)."""
    last = cursor.get("last") if isinstance(cursor, dict) and isinstance(cursor.get("last"), int) else None
    entries = parse_history(rows, clock, now, api_user)
    if not entries:
        return {"last": last}
    for g in group(fresh(entries, last, now)):
        row = tx.fetchone(
            """INSERT INTO config_change (tenant_id, device_id, at, source, actor, origin, summary, commands, n)
               VALUES (%(t)s, %(d)s, to_timestamp(%(at)s::double precision), %(s)s, %(by)s, %(o)s, %(sum)s, %(c)s, %(n)s)
               RETURNING id""",
            {"t": str(tenant_id), "d": str(device_id), "at": g[-1]["at"], "s": "api" if g[0]["mtc"] else "outside",
             "by": g[0]["by"] or "?", "o": "" if g[0]["mtc"] else _origin(tx, device_id, g[0]["by"], g[0]["at"], g[-1]["at"]),
             "sum": _summary(g), "c": _commands(g), "n": len(g)})
        if not g[0]["mtc"]:
            # a change made by hand: a record to decide, with the backups from before and after it (manual.py)
            from . import manual

            manual.recorded(tx, device_id, row["id"], g[0]["at"], g[-1]["at"])
    tx.execute("DELETE FROM config_change WHERE device_id = %(d)s AND at < now() - make_interval(days => %(k)s)",
               {"d": str(device_id), "k": KEEP_DAYS})
    return {"last": entries[-1]["rid"]}


def _iso(v: Any) -> str:
    return v.isoformat() if hasattr(v, "isoformat") else str(v)


def listing(tx: Tx, device_id: Any, days: int = 30, src: str = "", q: str = "", limit: int = 300) -> dict:
    """Device changes from the newest: {items: [{key, at, source, who, origin, summary, n, commands, result, backup_id}],
    counts: {all, controller, outside, auto}}. `source`: controller | outside | auto."""
    from . import guard

    p = {"d": str(device_id), "n": int(days) if days else KEEP_DAYS}
    plans = tx.fetchall(
        """SELECT pl.id, coalesce(pl.finished_at, pl.approved_at, pl.created_at) AS at, pl.approved_at, pl.finished_at,
                  pl.summary, pl.script, pl.status::text AS status, u.email, pl.verify_status, pl.verify_detail, pl.guard,
                  (pl.approved_by IS NULL AND pl.created_by IS NULL) AS auto
           FROM config_plan pl LEFT JOIN app_user u ON u.id = coalesce(pl.approved_by, pl.created_by)
           WHERE pl.device_id = %(d)s AND pl.status::text IN ('applied', 'failed', 'rolled_back', 'confirming')
             AND coalesce(pl.finished_at, pl.approved_at, pl.created_at) > now() - make_interval(days => %(n)s)""", p)
    items: list[dict] = []
    windows = []
    for r in plans:
        lines = [ln for ln in redact(r["script"]).splitlines() if ln.strip()][:MAX_COMMANDS]
        items.append({"key": f"p{r['id']}", "at": r["at"], "source": "auto" if r["auto"] else "controller",
                      "who": "automatika" if r["auto"] else (r["email"] or "?"), "origin": "controller",
                      "summary": r["summary"], "n": len(lines), "commands": [{"op": "+", "text": ln} for ln in lines],
                      "result": r["status"], "backup_id": None,
                      # the safeguard's look behind the device (guard.py): why the change was not confirmed
                      "guard_note": guard.note(r["guard"]) if r["status"] == "rolled_back" else "",
                      # check in the configuration after the change (planverify): pending | ok | failed | unverified | None
                      "verify": r["verify_status"], "verify_left": ((r["verify_detail"] or {}).get("changes") or [])[:10]})
        a = r["approved_at"] or r["at"]
        windows.append((a - dt.timedelta(minutes=1), (r["finished_at"] or a) + dt.timedelta(minutes=10)))
    outside_at = []
    for r in tx.fetchall(
            """SELECT id, at, source, actor, origin, summary, commands, n, decision FROM config_change
               WHERE device_id = %(d)s AND at > now() - make_interval(days => %(n)s)""", p):
        if r["source"] == "api":
            # a write by the service account while a plan was running = the same plan that is already in the list
            if any(a <= r["at"] <= b for a, b in windows):
                continue
            src_, who, origin = "controller", "controller", f"servisní účet {r['actor']}"
        else:
            src_, who, origin = "outside", r["actor"], r["origin"]
            outside_at.append(r["at"])
        items.append({"key": f"c{r['id']}", "at": r["at"], "source": src_, "who": who, "origin": origin,
                      "summary": r["summary"], "n": r["n"], "commands": r["commands"] if isinstance(r["commands"], list) else [],
                      "result": None, "backup_id": None,
                      # manual change: accepted | reverted | mixed | ack, None = waits for a decision (manual.py)
                      "decision": r["decision"], "open": src_ == "outside" and not r["decision"]})
    for r in tx.fetchall(
            """SELECT id, at, (after->>'backup_id')::bigint AS backup_id FROM audit_log
               WHERE action = 'device.config_changed' AND target = %(t)s AND coalesce(after->>'by_controller', 'false') <> 'true'
                 AND at > now() - make_interval(days => %(n)s)""", {**p, "t": f"device:{device_id}"}):
        # the change is already explained by the device history (an item within the last 26 h before the backup)
        if any(r["at"] - dt.timedelta(hours=26) <= x <= r["at"] for x in outside_at):
            continue
        items.append({"key": f"b{r['id']}", "at": r["at"], "source": "outside", "who": "neznámý",
                      "origin": "zjištěno porovnáním záloh", "summary": "Konfigurace se změnila mimo controller",
                      "n": 0, "commands": [], "result": None, "backup_id": r["backup_id"]})
    needle = q.strip().lower()
    if needle:
        items = [i for i in items if needle in " ".join(
            [i["summary"], i["who"], i["origin"]] + [c.get("text", "") for c in i["commands"]]).lower()]
    counts = {"all": len(items), "controller": 0, "outside": 0, "auto": 0}
    for i in items:
        counts[i["source"]] += 1
    if src in ("controller", "outside", "auto"):
        items = [i for i in items if i["source"] == src]
    items.sort(key=lambda i: i["at"], reverse=True)
    for i in items:
        i["at"] = _iso(i["at"])
    return {"items": items[:limit], "counts": counts}
