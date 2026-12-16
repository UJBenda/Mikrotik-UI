"""Time and DNS for managed devices: NTP always from the controller, DNS from the administration.

The controller runs as an NTP server (chrony from Debian); the administration (System → Time and DNS) only sets
where the controller itself takes time from (`ntp_upstream`). Managed switches and APs always have the controller
as the NTP server (`tunnel.controller_ip` – in local mode its LAN address, in remote mode the address management
comes into the tunnels from) and DNS servers from the administration (`dns`; empty = keep what the device gets from
DHCP). Monitored devices are not changed.

Stored in `system_setting` (key `netsvc`, operator only). Writing /etc/chrony is done by root: the web writes a
request `netsvc-request.json`, `mtc-netsvc.path` starts `mtc-admin netsvc-apply`, which loads the settings from
the DB, rewrites the chrony configuration and reloads it (state into `netsvc-status.json`).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

from .db import Database, operator_scope
from .services import ServiceError, audit

log = logging.getLogger("mtcontroller.netsvc")
KEY = "netsvc"
_HOST = re.compile(r"^(?=.{1,100}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$")
CHRONY_SOURCES = Path("/etc/chrony/sources.d/mtcontroller.sources")
CHRONY_CONF = Path("/etc/chrony/conf.d/mtcontroller.conf")
CHRONY_MAIN = Path("/etc/chrony/chrony.conf")
# local mode: devices are in the LAN – time only for private networks
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
MARK = "# vypnuto MikroTik Controllerem (zdroje času: sources.d/mtcontroller.sources): "


def defaults() -> dict:
    from . import regional

    return {"ntp_upstream": regional.ntp_servers(), "dns": []}


def validate(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ServiceError("neplatné nastavení")
    out = defaults()
    if data.get("ntp_upstream") is not None:
        up = data["ntp_upstream"]
        up = up if isinstance(up, list) else str(up).replace(";", ",").replace(" ", ",").split(",")
        up = [str(h).strip() for h in up if str(h).strip()]
        if not 1 <= len(up) <= 4:
            raise ServiceError("NTP pro controller: 1 až 4 servery")
        for h in up:
            if not _HOST.match(h):
                raise ServiceError(f"neplatný NTP server: {h!r}")
        out["ntp_upstream"] = up
    if data.get("dns") is not None:
        dns = data["dns"]
        dns = dns if isinstance(dns, list) else str(dns).replace(";", ",").replace(" ", ",").split(",")
        dns = [str(h).strip() for h in dns if str(h).strip()]
        if len(dns) > 3:
            raise ServiceError("DNS: nejvýš 3 servery")
        for h in dns:
            try:
                ipaddress.ip_address(h)
            except ValueError:
                raise ServiceError(f"DNS server musí být IP adresa: {h!r}") from None
        out["dns"] = dns
    return out


def load(db: Database) -> dict:
    with operator_scope(db) as tx:
        r = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
    try:
        return validate(r["data"] if r else {})
    except ServiceError:
        return defaults()


def save(db: Database, data: dict, user_id: Any = None, ip: str | None = None) -> dict:
    new = validate(data)
    with operator_scope(db) as tx:
        before = tx.fetchone("SELECT data FROM system_setting WHERE key = %(k)s", {"k": KEY})
        tx.execute("""INSERT INTO system_setting (key, data) VALUES (%(k)s, %(d)s)
                      ON CONFLICT (key) DO UPDATE SET data = EXCLUDED.data, updated_at = now()""",
                   {"k": KEY, "d": new})
        audit(tx, "system.netsvc", user_id=user_id, target="system:netsvc",
              before=before["data"] if before else None, after=new, ip=ip)
    return new


def device_view(db: Database, settings) -> dict:
    """What managed devices get: {"ntp": [controller address], "dns": [...], "isolate": …}.
    Isolation (no internet) only in local mode – in remote mode devices need the internet for SSTP."""
    return {"ntp": [settings.tunnel.controller_ip], "dns": load(db)["dns"], "isolate": bool(settings.tunnel.local)}


# --- chrony on the controller (root) ---------------------------------------------------------------------

def allow_nets(settings) -> list[str]:
    return PRIVATE if settings.tunnel.local else [settings.tunnel.pool]


def render_sources(data: dict) -> str:
    lines = ["# spravuje MikroTik Controller (Systém → Čas a DNS) – ruční úpravy se přepíšou"]
    lines += [f"server {h} iburst" for h in data["ntp_upstream"]]
    return "\n".join(lines) + "\n"


def render_conf(settings) -> str:
    lines = ["# spravuje MikroTik Controller – NTP server pro řízená zařízení"]
    lines += [f"allow {n}" for n in allow_nets(settings)]
    return "\n".join(lines) + "\n"


def disable_default_pool(text: str) -> str:
    """Disable the default `pool 2.debian.pool.ntp.org` – time only from the configured servers."""
    out = []
    for ln in text.splitlines(keepends=True):
        if re.match(r"\s*(pool|server)\s", ln):
            out.append(MARK + ln)
        else:
            out.append(ln)
    return "".join(out)


def status_path(data_dir: Path) -> Path:
    return data_dir / "netsvc-status.json"


def request_path(data_dir: Path) -> Path:
    return data_dir / "netsvc-request.json"


def write_request(data_dir: Path, who: str | None) -> None:
    """Web (without rights to /etc): a request for root – just a trigger, the data are in the DB."""
    p = request_path(data_dir)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"user": who, "at": dt.datetime.now(dt.timezone.utc).isoformat()}))
    os.replace(tmp, p)


def read_status(data_dir: Path) -> dict:
    try:
        return json.loads(status_path(data_dir).read_text())
    except (OSError, ValueError):
        return {}


def _run(*cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)


def apply(db: Database, settings, *, sources: Path = CHRONY_SOURCES, conf: Path = CHRONY_CONF,
          main: Path = CHRONY_MAIN, run: Callable = _run) -> dict:
    """`mtc-admin netsvc-apply` (root): chrony configuration by the DB and reload."""
    data = load(db)
    for path, text in ((sources, render_sources(data)), (conf, render_conf(settings))):
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    if main.is_file():
        old = main.read_text()
        new = disable_default_pool(old)
        if new != old:
            main.with_name(main.name + ".mtc-orig").write_text(old)
            tmp = main.with_name(main.name + ".tmp")
            tmp.write_text(new)
            os.chmod(tmp, 0o644)
            os.replace(tmp, main)
    r = run("systemctl", "restart", "chrony")
    ok = r.returncode == 0
    return {"ok": ok, "ntp_upstream": data["ntp_upstream"], "allow": allow_nets(settings),
            "error": None if ok else (r.stderr or r.stdout or "chrony nejde restartovat").strip()[:300]}


def apply_request(db: Database, settings, **kw) -> int:
    data_dir = settings.paths.data_dir
    req = request_path(data_dir)
    if req.exists():
        req.unlink()
    try:
        res = apply(db, settings, **kw)
    except Exception as e:  # noqa: BLE001 – the web must get the state
        log.exception("chrony se nepodařilo nastavit")
        res = {"ok": False, "error": str(e)[:300]}
    res["at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    p = status_path(data_dir)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(res))
    os.replace(tmp, p)
    try:
        import shutil

        shutil.chown(p, "mtcontroller", "mtcontroller")
    except (LookupError, PermissionError, OSError):
        pass
    return 0 if res["ok"] else 1
