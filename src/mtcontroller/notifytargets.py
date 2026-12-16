"""Notification targets managed in the administration (System → Notifications).

Target = where the controller sends alerts and incidents: Telegram, Slack, Nextcloud Talk, e-mail, JSON webhook.
Stored in the `notify_target` table (operator only), secrets encrypted via SecretBox with the context
`notify_target:<id>` – never returned from the API, only the information that it is filled in. Targets from
`config.toml` (`[[notify]]`) still apply and are visible read-only in the list. Sending itself is in notify.py.
"""

from __future__ import annotations

import datetime as dt
import logging
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from .config import NotifyTarget, Settings
from .db import Database, Tx, operator_scope
from .security import SealedSecret, SecretBox
from .services import NotFound, ServiceError, audit

log = logging.getLogger(__name__)

KINDS = ("telegram", "slack", "nextcloud_talk", "email", "json")
# which configuration fields a given kind uses (others are dropped)
FIELDS = {"telegram": ("chat_id", "thread_id", "url"), "slack": (), "nextcloud_talk": ("url",), "json": ("url",),
          "email": ("url", "mail_from", "mail_to")}
COMMON = ("min_severity", "language", "tenants")
NEEDS_SECRET = {"telegram", "slack", "nextcloud_talk", "json"}      # e-mail may be without a password
MAX_TARGETS = 20
MAX_SECRET = 2000


class StoredTarget(NotifyTarget):
    """Target from the database: keeps the secret in memory instead of a file."""
    secret_file: Path = Path("/dev/null")
    secret_value: str = ""
    id: str = ""

    def secret(self) -> str:
        return self.secret_value


def _ctx(tid: str) -> bytes:
    return f"notify_target:{tid}".encode()


def _open(box: SecretBox, r: dict) -> str:
    if not r.get("wrapped_key"):
        return ""
    return box.open(SealedSecret(bytes(r["wrapped_key"]), bytes(r["ciphertext"]), r["key_version"]), _ctx(str(r["id"]))).decode()


def _build(name: str, kind: str, config: dict, secret: str, tid: str = "") -> StoredTarget:
    try:
        return StoredTarget(name=name, kind=kind, secret_value=secret, id=tid, **config)
    except ValidationError as e:
        msg = str(e.errors()[0].get("msg", "neplatné nastavení"))
        raise ServiceError(msg.removeprefix("Value error, ")) from None


def clean(data: Any, old: dict | None = None) -> tuple[str, str, dict, str | None, bool]:
    """Validates the form. Returns (name, kind, configuration, new secret or None = keep, enabled)."""
    if not isinstance(data, dict):
        raise ServiceError("čekám objekt s nastavením")
    kind = str(data.get("kind") or (old or {}).get("kind") or "")
    if kind not in KINDS:
        raise ServiceError("neznámý druh cíle")
    if old and kind != old["kind"]:
        raise ServiceError("druh cíle nejde změnit – založ nový cíl")
    name = str(data.get("name") if "name" in data else (old or {}).get("name") or "").strip()
    if not 1 <= len(name) <= 60 or any(ord(c) < 32 for c in name):
        raise ServiceError("název cíle: 1–60 znaků")
    base = dict((old or {}).get("config") or {})
    base.update({k: v for k, v in data.items() if k in FIELDS[kind] or k in COMMON})
    config: dict = {}
    for k in (*FIELDS[kind], *COMMON):
        v = base.get(k)
        if v in (None, "", []):
            continue
        if k == "thread_id":
            if isinstance(v, bool) or not isinstance(v, int) or not 0 < v < 2**31:
                raise ServiceError("téma (thread_id) je kladné celé číslo")
        elif k in ("mail_to", "tenants"):
            if isinstance(v, str):
                v = [x.strip() for x in v.replace(";", ",").split(",") if x.strip()]
            if not isinstance(v, list) or len(v) > 50 or not all(isinstance(x, str) and len(x) <= 200 for x in v):
                raise ServiceError("seznam adres nebo zákazníků není platný")
        elif not isinstance(v, str) or len(v) > 500:
            raise ServiceError(f"neplatná hodnota {k}")
        else:
            v = v.strip()
        config[k] = v
    secret = data.get("secret")
    if secret is not None:
        if not isinstance(secret, str) or len(secret) > MAX_SECRET:
            raise ServiceError("tajemství je příliš dlouhé")
        secret = secret.strip() or None
    if secret is None and not (old and old.get("has_secret")) and kind in NEEDS_SECRET:
        raise ServiceError({"telegram": "vyplň token bota", "slack": "vyplň adresu webhooku"}.get(kind, "vyplň tajemství podpisu"))
    enabled = data.get("enabled", (old or {}).get("enabled", True))
    if not isinstance(enabled, bool):
        raise ServiceError("enabled: ano nebo ne")
    probe = secret or "x"
    if kind == "telegram" and secret is None:
        probe = "1234567:" + "x" * 35
    _build(name, kind, config, probe)                       # validation by the same rules as config.toml
    if secret is not None:
        from . import notify

        if kind == "telegram" and not notify._TG_TOKEN.fullmatch(secret):
            raise ServiceError("token bota má tvar 123456:ABC… (dostaneš ho od @BotFather)")
        if kind == "slack" and (not secret.startswith("https://") or any(c.isspace() for c in secret)):
            raise ServiceError("adresa webhooku musí začínat https://")
    return name, kind, config, secret, enabled


def _public(r: dict) -> dict:
    return {"id": str(r["id"]), "source": "db", "name": r["name"], "kind": r["kind"], "enabled": r["enabled"],
            "config": r["config"] or {}, "has_secret": r["wrapped_key"] is not None, "status": r["status"] or {}}


def listing(db: Database, settings: Settings) -> list[dict]:
    """Targets from the database and (read-only) from config.toml. Secrets are not returned."""
    with operator_scope(db) as tx:
        rows = tx.fetchall("SELECT * FROM notify_target ORDER BY name")
    out = [_public(r) for r in rows]
    for t in settings.notify:
        cfg = {k: getattr(t, k) for k in (*FIELDS[t.kind], *COMMON) if getattr(t, k) not in (None, "", [])}
        out.append({"id": None, "source": "file", "name": t.name, "kind": t.kind, "enabled": True, "config": cfg,
                    "has_secret": True, "status": {}})
    return out


def _row(tx: Tx, tid: str) -> dict:
    r = tx.fetchone("SELECT * FROM notify_target WHERE id = %(i)s FOR UPDATE", {"i": tid})
    if not r:
        raise NotFound("cíl notifikací neexistuje")
    return r


def _store_secret(tx: Tx, box: SecretBox, tid: str, secret: str) -> None:
    s = box.seal(secret.encode(), _ctx(tid))
    tx.execute("UPDATE notify_target SET wrapped_key = %(w)s, ciphertext = %(c)s, key_version = %(kv)s WHERE id = %(i)s",
               {"w": s.wrapped_key, "c": s.ciphertext, "kv": s.key_version, "i": tid})


def _taken(tx: Tx, settings: Settings, name: str, but: str | None = None) -> None:
    if any(t.name == name for t in settings.notify) or tx.fetchone(
            "SELECT 1 AS x FROM notify_target WHERE name = %(n)s AND id::text <> %(b)s", {"n": name, "b": but or ""}):
        raise ServiceError(f"cíl s názvem {name!r} už existuje")


def create(db: Database, box: SecretBox, settings: Settings, data: Any, user_id: Any = None, ip: str | None = None) -> str:
    name, kind, config, secret, enabled = clean(data)
    with operator_scope(db) as tx:
        if tx.fetchone("SELECT count(*) AS n FROM notify_target")["n"] >= MAX_TARGETS:
            raise ServiceError(f"cílů notifikací může být nejvýš {MAX_TARGETS}")
        _taken(tx, settings, name)
        tid = str(tx.fetchone(
            """INSERT INTO notify_target (kind, name, enabled, config, created_by)
               VALUES (%(k)s, %(n)s, %(e)s, %(c)s, %(u)s) RETURNING id""",
            {"k": kind, "n": name, "e": enabled, "c": config, "u": str(user_id) if user_id else None})["id"])
        if secret:
            _store_secret(tx, box, tid, secret)
        audit(tx, "notify_target.create", user_id=user_id, target=f"notify_target:{tid}",
              after={"name": name, "kind": kind, "enabled": enabled, "config": config}, ip=ip)
    return tid


def update(db: Database, box: SecretBox, settings: Settings, tid: str, data: Any, user_id: Any = None, ip: str | None = None) -> None:
    with operator_scope(db) as tx:
        old = _public(_row(tx, tid))
        name, kind, config, secret, enabled = clean(data, old)
        _taken(tx, settings, name, tid)
        tx.execute("UPDATE notify_target SET name = %(n)s, enabled = %(e)s, config = %(c)s, updated_at = now() WHERE id = %(i)s",
                   {"n": name, "e": enabled, "c": config, "i": tid})
        if secret:
            _store_secret(tx, box, tid, secret)
        audit(tx, "notify_target.update", user_id=user_id, target=f"notify_target:{tid}",
              before={"name": old["name"], "enabled": old["enabled"], "config": old["config"]},
              after={"name": name, "enabled": enabled, "config": config, "secret_changed": bool(secret)}, ip=ip)


def delete(db: Database, tid: str, user_id: Any = None, ip: str | None = None) -> None:
    with operator_scope(db) as tx:
        old = _public(_row(tx, tid))
        tx.execute("DELETE FROM notify_target WHERE id = %(i)s", {"i": tid})
        audit(tx, "notify_target.delete", user_id=user_id, target=f"notify_target:{tid}",
              before={"name": old["name"], "kind": old["kind"]}, ip=ip)


def stored(db: Database, box: SecretBox | None) -> list[StoredTarget]:
    """Enabled targets from the database ready for sending. A target that cannot be decrypted or built is skipped."""
    if box is None:
        return []
    with operator_scope(db) as tx:
        rows = tx.fetchall("SELECT * FROM notify_target WHERE enabled ORDER BY name")
    out = []
    for r in rows:
        try:
            out.append(_build(r["name"], r["kind"], r["config"] or {}, _open(box, r), str(r["id"])))
        except Exception as e:  # noqa: BLE001 – one broken target must not stop the others
            log.warning("notification target %s cannot be used: %s", r["name"], type(e).__name__)
    return out


def mark(db: Database, target: Any, error: str | None) -> None:
    """Records the result of the last send for a database target (for the interface)."""
    tid = getattr(target, "id", "")
    if not tid:
        return
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    st = {"last_error": error[:300], "last_error_at": now} if error else {"last_ok_at": now, "last_error": None}
    try:
        with operator_scope(db) as tx:
            tx.execute("UPDATE notify_target SET status = status || %(s)s WHERE id = %(i)s", {"s": st, "i": tid})
    except Exception:  # noqa: BLE001 – the state is informative only
        log.debug("could not write the notification target state")


def test(db: Database, box: SecretBox, settings: Settings, tid: str, user_id: Any = None, ip: str | None = None,
         post=None, smtp=None) -> None:
    """Test message to a database target (even a disabled one). A service error comes back as ServiceError."""
    from . import notify

    with operator_scope(db) as tx:
        r = _row(tx, tid)
        audit(tx, "notify_target.test", user_id=user_id, target=f"notify_target:{tid}", after={"name": r["name"]}, ip=ip)
    t = _build(r["name"], r["kind"], r["config"] or {}, _open(box, r), str(r["id"]))
    try:
        notify.send(t, {"id": 0, "tenant_id": "", "severity": "info", "message": "MikroTik Controller: zkušební notifikace"},
                    False, post or notify._post, smtp or notify._smtp_send, notify._lang(settings, t))
    except Exception as e:  # noqa: BLE001
        err = str(e) if isinstance(e, RuntimeError) else f"{type(e).__name__}: {e}"
        mark(db, t, err)
        raise ServiceError(f"zkušební zpráva se neodeslala: {err[:300]}") from None
    mark(db, t, None)
