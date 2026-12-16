"""Checking plan commands against the RouterOS console dictionary (the "MikroTik Config Validator" thread).

Before a plan is approved (and on a button in the preview) both the script and the revert script are walked: every
command starting with `/` is split into a path, a command and parameter names and verified against the
`/console/inspect request=child` tree of that device. The tree is read only for paths the plan uses and stored per
device and RouterOS version (`console_dict`) – later plans no longer ask the device. Syntax is checked, not intent:
a typo in a path, a non-existent command or parameter (other version, missing package).

- Not checked: parameter values, conditions in `[find where …]`, string contents (script source in
  `source=`/`on-event=`), commands relative to the path (without `/`) and scripting commands `:if`, `:foreach`…
  (their `{ … }` blocks are walked though).
- When the device does not answer and the dictionary is not cached, the plan passes with an "unchecked" note
  (an offline device gets the plan only after it connects anyway).
- The mode is set by the operator (Settings → System status): `block` (default) errors stop the approval,
  `warn` only stores them with the plan, `off` disables the check. Nothing is downloaded from the internet.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from .db import Database, Tx, operator_scope, tenant_scope
from .services import ServiceError, audit

log = logging.getLogger(__name__)

KEY = "cmdcheck"
MODES = ("block", "warn", "off")
DEFAULT = {"mode": "block"}
MAX_FETCH = 300          # queries to the device in one check (new paths); the rest = unchecked
FETCH_ENABLED = True     # tests disable it (devices do not exist)
# tests: replacement for reading from the device – (path as a tuple) → {name: node-type} or None
FETCH: Callable[[tuple[str, ...]], dict[str, str] | None] | None = None


# --- rozklad skriptu ---------------------------------------------------------------------------------------

_OPEN = {"[": "]", "(": ")", "{": "}"}


def _skip_string(src: str, i: int) -> int:
    """i points at `"`; returns the index after the closing quote."""
    i += 1
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        i += 1
    return i


def _match(src: str, i: int) -> int:
    """i points at an opening bracket; returns the index of the matching closing one (inside a string it does not count)."""
    stack = [_OPEN[src[i]]]
    i += 1
    while i < len(src) and stack:
        c = src[i]
        if c == '"':
            i = _skip_string(src, i)
            continue
        if c in _OPEN:
            stack.append(_OPEN[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i
        i += 1
    return len(src) - 1


def statements(src: str) -> list[list[str]]:
    """Script → commands (lists of words). The contents of `{ … }` blocks are split separately and added as further
    commands; strings and `[ … ]`, `( … )` stay one word."""
    out: list[list[str]] = []
    cur: list[str] = []
    blocks: list[str] = []
    i, n = 0, len(src)

    def flush() -> None:
        if cur:
            out.append(cur[:])
            cur.clear()

    while i < n:
        c = src[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "\\" and src[i + 1:i + 2] == "\n":
            i += 2
            continue
        if c in "\n;":
            flush()
            i += 1
            continue
        if c == "#" and not cur:
            while i < n and src[i] != "\n":
                i += 1
            continue
        start = i
        while i < n and src[i] not in " \t\r\n;":
            ch = src[i]
            if ch == '"':
                i = _skip_string(src, i)
                continue
            if ch in _OPEN:
                j = _match(src, i)
                if ch == "{":
                    blocks.append(src[i + 1:j])
                i = j + 1
                continue
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            i += 1
        cur.append(src[start:i])
    flush()
    for b in blocks:
        out += statements(b)
    return out


# --- dictionary ----------------------------------------------------------------------------------------------

class Dict:
    """Console tree of one device: cache in the DB + reading from the device per path."""

    def __init__(self, db: Database, tenant_id: Any, dev: dict, box: Any = None) -> None:
        self.db, self.tenant_id, self.dev, self.box = db, tenant_id, dev, box
        self.version = str(dev.get("ros_version") or "")
        self.mem: dict[tuple[str, ...], dict[str, str] | None] = {}
        self.fetched = 0
        self.unreachable: str | None = None
        self._api = None
        with tenant_scope(db, tenant_id) as tx:
            for r in tx.fetchall("SELECT path, kids FROM console_dict WHERE device_id = %(d)s AND version = %(v)s",
                                 {"d": str(dev["id"]), "v": self.version}):
                self.mem[tuple(p for p in r["path"].split(",") if p)] = r["kids"]

    def _fetch(self, path: tuple[str, ...]) -> dict[str, str] | None:
        if FETCH is not None:
            return FETCH(path)
        if not FETCH_ENABLED or self.unreachable:
            return None
        if self._api is None:
            from .services import device_api

            try:
                if self.box is None:
                    from .security import get_box

                    self.box = get_box()
                with tenant_scope(self.db, self.tenant_id) as tx:
                    d = tx.fetchone("""SELECT id, host(tunnel_ip) AS tunnel_ip, api_cert_fingerprint AS fp FROM device
                                       WHERE id = %(d)s""", {"d": str(self.dev["id"])})
                    self._api = device_api(tx, self.box, d, timeout=5.0)
            except Exception as e:     # noqa: BLE001 – no tunnel / fingerprint
                self.unreachable = str(e)
                return None
        body: dict[str, str] = {"request": "child"}
        if path:
            body["path"] = ",".join(path)
        try:
            rows = self._api.request("POST", "/console/inspect", body, read=True)
        except Exception as e:         # noqa: BLE001 – the device does not answer
            self.unreachable = str(e)
            return None
        return {str(r.get("name")): str(r.get("node-type")) for r in rows or []
                if isinstance(r, dict) and r.get("type") == "child" and r.get("name")}

    def kids(self, path: tuple[str, ...]) -> dict[str, str] | None:
        if path in self.mem:
            return self.mem[path]
        if self.fetched >= MAX_FETCH:
            return None
        self.fetched += 1
        k = self._fetch(path)
        if k is None:
            return None
        self.mem[path] = k
        if self.version:
            with tenant_scope(self.db, self.tenant_id) as tx:
                tx.execute("""INSERT INTO console_dict (tenant_id, device_id, version, path, kids)
                              VALUES (%(t)s, %(d)s, %(v)s, %(p)s, %(k)s)
                              ON CONFLICT (device_id, version, path) DO UPDATE SET kids = EXCLUDED.kids, fetched_at = now()""",
                           {"t": str(self.tenant_id), "d": str(self.dev["id"]), "v": self.version, "p": ",".join(path), "k": k})
        return k

    def close(self) -> None:
        close = getattr(self._api, "close", None)
        if close:
            close()


# --- kontrola ----------------------------------------------------------------------------------------------

def check_statement(words: list[str], kids: Callable[[tuple[str, ...]], dict[str, str] | None]) -> tuple[str, Any]:
    """→ ("ok" | "error" | "unknown" | "skip", error as (kind, path, name))."""
    if not words or not words[0].startswith("/"):
        return "skip", None
    head = [w for w in words[0].split("/") if w]
    rest = words[1:]
    path: list[str] = []
    seq = head + rest
    for idx, w in enumerate(seq):
        if idx >= len(head) and ("=" in w or w[:1] in '["($!'):
            return "skip", None      # only a context switch (path without a command) – nothing to verify
        k = kids(tuple(path))
        if k is None:
            return "unknown", None
        t = k.get(w)
        if t is None:
            return "error", ("item", "/" + "/".join(path), w)
        path.append(w)
        if t == "cmd":
            args = kids(tuple(path))
            if args is None:
                return "unknown", None
            for a in seq[idx + 1:]:
                if a[:1] in '["($' or "=" not in a:
                    continue
                name = a.split("=", 1)[0]
                if not name or name.startswith(".") or name.startswith("!"):
                    continue
                if args.get(name) != "arg":
                    return "error", ("arg", "/" + "/".join(path), name)
            return "ok", None
        if t not in ("dir", "path"):
            return "error", ("node", "/" + "/".join(path), w)
    return "skip", None


def describe(kind: str, path: str, name: str) -> str:
    if kind == "arg":
        return f"{path}: neznámý parametr „{name}“"
    if kind == "node":
        return f"{path}: „{name}“ není menu ani příkaz"
    return f"{path}: neznámá položka „{name}“"


def check_script(src: str, kids: Callable[[tuple[str, ...]], dict[str, str] | None], label: str) -> dict:
    errors, unknown, ok = [], 0, 0
    for n, words in enumerate(statements(src or "")):
        st, why = check_statement(words, kids)
        if st == "error":
            line = " ".join(words)
            kind, path, name = why
            errors.append({"where": label, "kind": kind, "path": path, "name": name, "error": describe(kind, path, name),
                           "line": line[:200] + ("…" if len(line) > 200 else "")})
        elif st == "unknown":
            unknown += 1
        elif st == "ok":
            ok += 1
    return {"errors": errors, "unknown": unknown, "ok": ok}


def load_settings(db: Database) -> dict:
    with operator_scope(db) as tx:
        r = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
    d = dict(DEFAULT)
    if r and isinstance(r["data"], dict) and r["data"].get("mode") in MODES:
        d["mode"] = r["data"]["mode"]
    return d


def save_settings(db: Database, data: Any, user_id: Any = None, ip: str | None = None) -> dict:
    mode = (data or {}).get("mode") if isinstance(data, dict) else None
    if mode not in MODES:
        raise ServiceError("kontrola příkazů: block, warn nebo off")
    with operator_scope(db) as tx:
        before = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
        tx.execute("""INSERT INTO system_setting (key, data) VALUES (%(k)s, %(d)s)
                      ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()""",
                   {"k": KEY, "d": {"mode": mode}})
        audit(tx, "system.cmdcheck", user_id=user_id, target="system:cmdcheck",
              before=before["data"] if before else None, after={"mode": mode}, ip=ip)
    return {"mode": mode}


def check_plan(db: Database, tenant_id: Any, plan_id: int, box: Any = None) -> dict:
    """Checks the plan script and revert, stores the result with the plan and returns it."""
    with tenant_scope(db, tenant_id) as tx:
        p = tx.fetchone("""SELECT p.id, p.script, p.revert_script, d.id AS device_id, d.ros_version
                           FROM config_plan p JOIN device d ON d.id = p.device_id WHERE p.id = %(i)s""", {"i": plan_id})
    if not p:
        from .services import NotFound

        raise NotFound("plán neexistuje")
    d = Dict(db, tenant_id, {"id": p["device_id"], "ros_version": p["ros_version"]}, box)
    try:
        a = check_script(p["script"], d.kids, "change")
        b = check_script(p["revert_script"] or "", d.kids, "revert")
    finally:
        d.close()
    res = {"errors": a["errors"] + b["errors"], "checked": a["ok"] + b["ok"] + len(a["errors"]) + len(b["errors"]),
           "unchecked": a["unknown"] + b["unknown"], "version": p["ros_version"],
           "reason": d.unreachable if (a["unknown"] or b["unknown"]) else None}
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("UPDATE config_plan SET cmd_check = %(c)s WHERE id = %(i)s", {"c": res, "i": plan_id})
    return res


def gate(db: Database, tenant_id: Any, plan_id: int, user_id: Any = None, ip: str | None = None, box: Any = None) -> dict | None:
    """Before approval: block mode and errors → audit (committed) and an exception; otherwise the result (None = off)."""
    mode = load_settings(db)["mode"]
    if mode == "off":
        return None
    try:
        res = check_plan(db, tenant_id, plan_id, box)
    except ServiceError:
        raise
    except Exception as e:      # noqa: BLE001 – the check must not break approval because of its own error
        log.warning("kontrola příkazů plánu %s selhala: %s", plan_id, e)
        return {"errors": [], "checked": 0, "unchecked": 0, "reason": str(e)}
    if res["errors"] and mode == "block":
        with tenant_scope(db, tenant_id) as tx:
            audit(tx, "plan.check_failed", tenant_id=tenant_id, user_id=user_id, target=f"plan:{plan_id}",
                  after={"plan_id": plan_id, "errors": res["errors"][:20]}, ip=ip)
        first = res["errors"][0]
        raise ServiceError(f"kontrola příkazů našla chyby ({len(res['errors'])}), první: {first['path']} {first['name']} "
                           "– plán se neposlal")
    return res
