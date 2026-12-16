"""Routes to devices via the concentrator they are currently connected to.

With two concentrators one static route of the pool is not enough: after a device switches to vpn2 the
management would still go via vpn1. Therefore the worker (when `tunnel.manage_routes` is on) compares the active
SSTP sessions on the concentrators with the /32 routes in the main table every minute and aligns them.

- It manages only its own routes – marked with the protocol PROTO (`ip route … proto 186`); other routes are not
  touched. The static route of the whole pool stays as a fallback.
- A concentrator that did not answer is not considered empty: its routes stay.
- Addresses from the concentrator are validated (must be in the pool) before they go to `ip`.
- The worker needs CAP_NET_ADMIN (a systemd drop-in, see docs/install.md).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
from typing import Callable
from urllib.parse import urlsplit

from .config import ConcentratorConfig, Settings

log = logging.getLogger("mtc.routes")

PROTO = "186"

Runner = Callable[[list[str], str | None], str]


def _run(args: list[str], stdin: str | None = None) -> str:
    r = subprocess.run(["ip", *args], input=stdin, capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"ip {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def gateway(c: ConcentratorConfig) -> str:
    """Concentrator address in the controller network (route_via, otherwise the host from api_url)."""
    gw = c.route_via or urlsplit(c.api_url).hostname or ""
    return str(ipaddress.ip_address(gw))


def current(run: Runner = _run) -> dict[str, str]:
    out = {}
    for r in json.loads(run(["-j", "-4", "route", "show", "proto", PROTO], None) or "[]"):
        dst, gw = str(r.get("dst", "")), r.get("gateway")
        if gw and dst:
            out[dst.split("/")[0]] = gw
    return out


def desired(settings: Settings, sessions: dict[str, dict[str, str] | None]) -> tuple[dict[str, str], set[str]]:
    """Returns ({device ip: gateway}, {gateways of concentrators that did not answer}).
    The order of concentrators in the configuration decides when a device is seen on two."""
    pool = ipaddress.ip_network(settings.tunnel.pool)
    want: dict[str, str] = {}
    unknown: set[str] = set()
    for c in settings.tunnel.concentrators:
        gw = gateway(c)
        s = sessions.get(c.name)
        if s is None:
            unknown.add(gw)
            continue
        for addr in s.values():
            try:
                ip = ipaddress.ip_address(str(addr).split("/")[0])
            except ValueError:
                continue
            if ip in pool and str(ip) not in want:
                want[str(ip)] = gw
    return want, unknown


def plan(have: dict[str, str], want: dict[str, str], unknown: set[str]) -> list[str]:
    """Commands for `ip -batch`."""
    cmds = [f"route replace {ip}/32 via {gw} proto {PROTO}" for ip, gw in sorted(want.items()) if have.get(ip) != gw]
    cmds += [f"route del {ip}/32 proto {PROTO}" for ip, gw in sorted(have.items())
             if ip not in want and gw not in unknown]
    return cmds


def sync(settings: Settings, providers, run: Runner = _run) -> int:
    """Aligns routes by the active sessions. Returns the number of changes."""
    sessions: dict[str, dict[str, str] | None] = {}
    for p in providers:
        try:
            sessions[p.name] = p.active_sessions()
        except Exception as e:  # noqa: BLE001 – unreachable concentrator
            log.warning("routes: concentrator %s did not answer: %s", p.name, e)
            sessions[p.name] = None
        finally:
            close = getattr(getattr(p, "api", None), "close", None)
            if close:
                close()
    want, unknown = desired(settings, sessions)
    cmds = plan(current(run), want, unknown)
    if cmds:
        run(["-force", "-batch", "-"], "\n".join(cmds) + "\n")
        log.info("routes: %d changes (%s)", len(cmds), "; ".join(cmds[:5]))
    return len(cmds)
