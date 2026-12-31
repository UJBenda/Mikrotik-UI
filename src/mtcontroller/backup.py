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


# --- restore script -------------------------------------------------------------------------------------

# leftovers of a change safeguard of the controller – must never come back with a restore (they would revert it)
_SAFE_LEFTOVERS = re.compile(r'\bname="?(mtc-reverted|mtc-revert|mtc-confirm-tick|mtc-confirm)"?(\s|$)')
# every on-error declares the global itself – it does not rely on the scope of the import
ERR = ":global mtcObnova; :set mtcObnova ($mtcObnova + 1);"
_CERT_PARAM = re.compile(r'\s+certificate=("[^"]*"|\S+)')


def export_commands(text: str) -> list[tuple[str, str]]:
    """Export → [(menu, command)]: continuation lines joined (an odd number of backslashes at the end of a line),
    comments and empty lines dropped. `/interface bridge port` + `add …` → ("/interface bridge port", "add …").
    A menu line has the whole path (an export never puts a command on the same line)."""
    out: list[tuple[str, str]] = []
    path, buf = "", ""
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        if buf:
            line = buf + line.lstrip()
            buf = ""
        tail = len(line) - len(line.rstrip("\\"))
        if tail % 2 == 1:
            buf = line[:-1]
            continue
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("/"):
            path = s          # an export writes the menu on its own line ("/interface bridge port")
            continue
        out.append((path, s))
    return out


def restore_script(text: str, *, identity: str, serial: str, taken_at: str, admin_password: str) -> str:
    """A device backup (export) turned into a script for a restore onto a device after
    `/system reset-configuration no-defaults=yes run-after-reset=…`:

    - every command in `:do { } on-error={ }` – one failed line does not stop the import (a raw export stops at the
      first error, e.g. at `certificate=mtc-rest`, which is never in an export); failures are counted and logged
      (`obnova: …`),
    - `certificate=` is left out of `/ip service` (certificates are not in an export – the controller creates the
      management certificate again: Re-establish management),
    - leftovers of the controller safeguard (mtc-revert, mtc-confirm…) are left out,
    - the bridge comes up without VLAN filtering, which is switched on only at the very end (as MikroTik recommends),
    - at the start a delay (interfaces are not ready right after a reset), at the end the admin password (after
      `no-defaults` admin has none).
    Pure ASCII (an export is ASCII; anything else is dropped)."""
    from .routeros import q

    def ascii_only(s: str) -> str:
        return s.encode("ascii", "ignore").decode()

    body: list[str] = []
    vlan_bridges: list[str] = []
    skipped = 0
    for menu, cmd in export_commands(ascii_only(text)):
        if menu in ("/system script", "/system scheduler") and _SAFE_LEFTOVERS.search(cmd):
            skipped += 1
            continue
        if menu == "/ip service":
            cmd = _CERT_PARAM.sub("", cmd)
            if re.match(r"set (www-ssl|api-ssl)\b", cmd):
                # without its certificate the service cannot run – Re-establish management turns it on again
                cmd = re.sub(r"\s+disabled=no\b", "", cmd)
        if menu == "/interface bridge" and cmd.startswith("add ") and re.search(r"\bvlan-filtering=yes\b", cmd):
            m = re.search(r'\bname=("[^"]*"|\S+)', cmd)
            if m:
                vlan_bridges.append(m.group(1).strip('"'))
                cmd = re.sub(r"\s+vlan-filtering=yes\b", "", cmd)
        what = re.sub(r"[^\x20-\x7e]", "", f"{menu} {cmd}")[:70]
        body.append(f":do {{ {menu} {cmd} }} on-error={{ {ERR} :log warning {q('obnova: nejde ' + what)} }}")
    n_cmds = len(body)
    for b in vlan_bridges:
        body.append(f":do {{ /interface bridge set [find name={q(b)}] vlan-filtering=yes }} on-error={{ {ERR} "
                    f":log warning {q('obnova: nejde zapnout vlan-filtering na ' + b)} }}")
    head = [f"# Restore of {ascii_only(identity)[:60]} ({ascii_only(serial)[:40]}) from the backup of {taken_at}",
            "# Generated by the MikroTik controller. Upload it to the device and run:",
            "#   /system reset-configuration no-defaults=yes skip-backup=yes run-after-reset=<this file>",
            "# Then check: /log print where message~\"obnova\"",
            ":delay 15s",
            ":global mtcObnova 0",
            ':log info "obnova: zacina"']
    tail = [f':do {{ /user set [find name="admin"] password={q(admin_password)} }} on-error={{ '
            f'{ERR} :log warning "obnova: nejde nastavit heslo admin" }}',
            ':global mtcObnova; :log info ("obnova: hotovo, chyb: " . $mtcObnova)',
            '/system script environment remove [find name="mtcObnova"]',
            f"# {n_cmds} commands from the backup, {skipped} left out (controller safeguard leftovers)"]
    return "\n".join(head + body + tail) + "\n"


def _ctx(device_id: Any) -> bytes:
    return f"backup:{device_id}".encode()


def store(db: Database, box: SecretBox, tenant_id: Any, device_id: Any, text: str,
          reason: str = "scheduled", only_changes: bool = False, policy: dict | None = None) -> dict:
    """Stores the export as a new version. `only_changes`: without a change no new version is created (only the time of
    the last backup moves). `policy`: retention – older versions of the device are pruned after saving."""
    from . import manual

    raw = text.encode()
    content_sha = hashlib.sha256(normalize(text).encode()).hexdigest()
    sealed = box.seal(raw, _ctx(device_id))
    with tenant_scope(db, tenant_id) as tx:
        prev = tx.fetchone(
            "SELECT id, content_sha FROM device_backup WHERE device_id = %(d)s ORDER BY id DESC LIMIT 1",
            {"d": str(device_id)})
        changed = prev is None or prev["content_sha"] != content_sha
        if only_changes and not changed and reason == "scheduled":
            # identical to the last version: only "checked, no change since …"; older identical versions are pruned
            tx.execute("UPDATE device SET backup_at = now(), backup_error = NULL, backup_retry_at = NULL WHERE id = %(d)s", {"d": str(device_id)})
            if policy:
                from . import devbackup

                devbackup.prune(tx, device_id, policy)
            manual.backup_stored(tx, device_id, prev["id"])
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
        # the "after" of manual changes that wait for one – pinned before the retention runs
        manual.backup_stored(tx, device_id, row["id"])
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
