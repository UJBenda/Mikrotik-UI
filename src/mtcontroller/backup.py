"""Configuration backups over REST: `/export show-sensitive file=…`, reading the file in chunks (`/file/read`,
max 32 KiB per query; fallback to the `contents` property for files up to ~60 KiB), deleting the file on the device.

The export contains passwords, so it is stored only encrypted (SecretBox, context bound to the device) and
decrypted only for download/diff with an audit.
Experimental: the behaviour of `/file/read` over REST needs to be verified on a device.
"""

from __future__ import annotations

import difflib
import hashlib
import hmac
import logging
import os
import re
import time
from typing import Any

from .db import Database, Tx, tenant_scope
from .rosapi import RosApi, RosApiError
from .security import SealedSecret, SecretBox
from .services import audit

log = logging.getLogger("mtc.backup")

FILE = "mtc-backup"
CHUNK = 32768
MAX_SIZE = 8 * 1024 * 1024


class BackupError(Exception):
    pass


def _find_file(api: RosApi) -> dict | None:
    for f in api.get("/file") or []:
        name = str(f.get("name", ""))
        if name == f"{FILE}.rsc" or name.endswith(f"/{FILE}.rsc"):
            return f
    return None


def fetch_export(api: RosApi, wait_s: float = 20.0) -> str:
    old = _find_file(api)
    if old:
        api.delete(f"/file/{old['.id']}")
    try:
        api.post("/export", {"file": FILE, "show-sensitive": ""})
    except RosApiError as e:
        if e.status and e.status >= 400:
            # older versions without show-sensitive (sensitive data are then not in the export)
            api.post("/export", {"file": FILE})
        else:
            raise
    deadline = time.monotonic() + wait_s
    f, last_size = None, -1
    while time.monotonic() < deadline:
        f = _find_file(api)
        if f:
            size = int(str(f.get("size", "0")).split()[0] or 0)
            if size > 0 and size == last_size:
                break
            last_size = size
        time.sleep(1.0)
    if not f:
        raise BackupError("export soubor se na zařízení neobjevil")
    size = int(str(f.get("size", "0")).split()[0] or 0)
    if size > MAX_SIZE:
        raise BackupError(f"export je příliš velký ({size} B)")
    try:
        text = _read_chunks(api, str(f["name"]), size)
    except RosApiError:
        text = None
    if text is None or len(text.encode()) < size:
        contents = f.get("contents")
        if contents is None:
            raise BackupError("soubor nejde přečíst (/file/read ani contents)")
        text = contents
    try:
        api.delete(f"/file/{f['.id']}")
    except RosApiError:
        log.warning("could not delete %s on the device", f.get("name"))
    if not text.strip():
        raise BackupError("export je prázdný")
    return text


def _read_chunks(api: RosApi, name: str, size: int) -> str | None:
    parts: list[str] = []
    offset = 0
    while offset < max(size, 1):
        r = api.post("/file/read", {"file": name, "offset": str(offset), "chunk-size": str(CHUNK),
                                    "as-value": ""})
        if isinstance(r, list):
            r = r[0] if r else {}
        data = (r or {}).get("data")
        if data is None:
            return None
        if not data:
            break
        parts.append(data)
        offset += len(data.encode())
        if len(data.encode()) < CHUNK:
            break
    return "".join(parts)


def normalize(text: str) -> str:
    """Without the header with the export date – to detect real changes."""
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[0].startswith("# ") and " by RouterOS " in lines[0]:
        lines = lines[1:]
    return "\n".join(lines).strip() + "\n"


def _ctx(device_id: Any) -> bytes:
    return f"backup:{device_id}".encode()


def store(db: Database, box: SecretBox, tenant_id: Any, device_id: Any, text: str,
          reason: str = "scheduled", only_changes: bool = False, policy: dict | None = None) -> dict:
    """Stores the export as a new version. `only_changes`: without a change no new version is created (only the time of
    the last backup moves). `policy`: retention – older versions of the device are pruned after saving."""
    raw = text.encode()
    content_sha = hashlib.sha256(normalize(text).encode()).hexdigest()
    sealed = box.seal(raw, _ctx(device_id))
    with tenant_scope(db, tenant_id) as tx:
        prev = tx.fetchone(
            "SELECT content_sha FROM device_backup WHERE device_id = %(d)s ORDER BY id DESC LIMIT 1",
            {"d": str(device_id)})
        changed = prev is None or prev["content_sha"] != content_sha
        if only_changes and not changed and reason == "scheduled":
            # identical to the last version: only "checked, no change since …"; older identical versions are pruned
            tx.execute("UPDATE device SET backup_at = now(), backup_error = NULL, backup_retry_at = NULL WHERE id = %(d)s", {"d": str(device_id)})
            if policy:
                from . import devbackup

                devbackup.prune(tx, device_id, policy)
            since = tx.fetchone("""SELECT max(taken_at) FILTER (WHERE changed) AS t FROM device_backup
                                   WHERE device_id = %(d)s""", {"d": str(device_id)})
            return {"id": None, "changed": False, "skipped": True, "unchanged_since": (since or {}).get("t")}
        row = tx.fetchone(
            """INSERT INTO device_backup (tenant_id, device_id, reason, size_bytes, sha256, content_sha,
                   changed, wrapped_key, ciphertext, key_version)
               VALUES (%(t)s, %(d)s, %(r)s, %(sz)s, %(sha)s, %(csha)s, %(ch)s, %(w)s, %(c)s, %(kv)s)
               RETURNING id, taken_at, changed""",
            {"t": str(tenant_id), "d": str(device_id), "r": reason, "sz": len(raw),
             "sha": hashlib.sha256(raw).hexdigest(), "csha": content_sha, "ch": changed,
             "w": sealed.wrapped_key, "c": sealed.ciphertext, "kv": sealed.key_version})
        tx.execute("UPDATE device SET backup_at = now(), backup_error = NULL, backup_retry_at = NULL WHERE id = %(d)s", {"d": str(device_id)})
        if policy:
            from . import devbackup

            devbackup.prune(tx, device_id, policy)
        if changed and prev is not None:
            # a configuration change since the last backup – if the controller did not make it, it is drift
            recent_plan = tx.fetchone(
                """SELECT 1 FROM config_plan WHERE device_id = %(d)s AND status = 'applied'
                   AND finished_at > now() - interval '1 day'""", {"d": str(device_id)})
            audit(tx, "device.config_changed", tenant_id=tenant_id, target=f"device:{device_id}",
                  after={"backup_id": row["id"], "by_controller": bool(recent_plan)})
    return row


def load_text(tx: Tx, box: SecretBox, device_id: Any, backup_id: int) -> str:
    row = tx.fetchone(
        "SELECT wrapped_key, ciphertext, key_version FROM device_backup WHERE id = %(i)s AND device_id = %(d)s",
        {"i": backup_id, "d": str(device_id)})
    if not row:
        raise BackupError("záloha neexistuje")
    return box.open(SealedSecret(bytes(row["wrapped_key"]), bytes(row["ciphertext"]), row["key_version"]),
                    _ctx(device_id)).decode()


_SECRET_RE = re.compile(r'((?:password|passphrase|secret|private-key|psk|authentication-key|key)=)("[^"]*"|\S+)')


def redact(text: str, key: bytes) -> str:
    """For the diff in the UI: replaces a password value with a marker from an HMAC with a one-time key – a password
    change is visible in the diff, the value cannot be learned from it."""
    def sub(m: re.Match) -> str:
        tag = hmac.new(key, m.group(2).encode(), hashlib.sha256).hexdigest()[:8]
        return f"{m.group(1)}***{tag}"

    return _SECRET_RE.sub(sub, text)


def diff(old: str, new: str, context: int = 3, names: tuple[str, str] = ("předchozí", "aktuální")) -> str:
    key = os.urandom(16)
    return "".join(difflib.unified_diff(
        redact(normalize(old), key).splitlines(keepends=True),
        redact(normalize(new), key).splitlines(keepends=True),
        fromfile=names[0], tofile=names[1], n=context))
