"""Admin API: device detail, modules, backups, change plans, topology."""

from __future__ import annotations

import re

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .. import (analysis, backup, firewall, inventory, oui, packages, plans, portcfg, porthistory, ports, portview,
               profiles, ros_versions)
from ..auth import MANAGE, OPERATE, READ, Principal
from ..db import tenant_scope
from ..services import NotFound, ServiceError, audit
from .admin import _err, _json, _uuid, endpoint
from .app import client_ip, get_state, json_response

T = "/api/admin/tenants/{tenant_id}"


def _int(v, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _summary(inv: dict) -> dict:
    res = inv.get("resource") if isinstance(inv.get("resource"), dict) else {}
    rb = inv.get("routerboard") if isinstance(inv.get("routerboard"), dict) else {}
    upd = inv.get("update") if isinstance(inv.get("update"), dict) else {}

    def pct(free, total):
        try:
            return round(100 - 100 * int(free) / int(total))
        except (TypeError, ValueError, ZeroDivisionError):
            return None

    return {
        "board": res.get("board-name"), "version": res.get("version"), "uptime": res.get("uptime"),
        "cpu_load": res.get("cpu-load"), "cpu": res.get("cpu"), "architecture": res.get("architecture-name"),
        "memory_used_pct": pct(res.get("free-memory"), res.get("total-memory")),
        "hdd_used_pct": pct(res.get("free-hdd-space"), res.get("total-hdd-space")),
        "firmware": rb.get("current-firmware"), "firmware_upgrade": rb.get("upgrade-firmware"),
        "serial": rb.get("serial-number"),
        "update_channel": upd.get("channel"), "latest_version": upd.get("latest-version"),
        "update_status": upd.get("status"),
    }


@endpoint(READ)
async def device_detail(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone(
                """SELECT d.id, d.serial, d.identity, d.model, d.ros_version, d.role, d.state, d.note,
                          host(d.tunnel_ip) AS tunnel_ip, d.site_id, s.name AS site, d.concentrator,
                          d.last_checkin_at, d.last_status, d.adopted_at, d.inventory_at, d.inventory_error,
                          d.backup_at, d.managed_at,
                          (SELECT c.params->>'name' FROM device_command c WHERE c.device_id = d.id
                            AND c.kind = 'set_identity' AND c.status IN ('queued', 'sent')
                            ORDER BY c.id DESC LIMIT 1) AS identity_pending
                   FROM device d LEFT JOIN site s ON s.id = d.site_id WHERE d.id = %(d)s""", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            inv = inventory.load(tx, did)
            backups = tx.fetchall(
                """SELECT id, taken_at, reason, size_bytes, changed FROM device_backup
                   WHERE device_id = %(d)s ORDER BY id DESC LIMIT 30""", {"d": did})
            pl = tx.fetchall(
                """SELECT id, module, summary, status, created_at, approved_at, finished_at
                   FROM config_plan WHERE device_id = %(d)s ORDER BY id DESC LIMIT 20""", {"d": did})
            cmds = tx.fetchall(
                """SELECT id, kind, status, attempts, created_at, finished_at FROM device_command
                   WHERE device_id = %(d)s ORDER BY id DESC LIMIT 20""", {"d": did})
            modes = plans.module_modes(tx, did)
            dev_alerts = tx.fetchall(
                """SELECT id, kind, subject, severity::text AS severity, message, opened_at, acknowledged_at
                   FROM alert WHERE device_id = %(d)s AND resolved_at IS NULL ORDER BY opened_at DESC""", {"d": did})
            conn = portview.connected(inv, portview.recent_clients(tx, did), portview.managed_roles(tx))
            anomaly = portview.anomalies(tx, did, inv)
            profs = profiles.list_profiles(tx)
            svids = profiles.site_vlans(tx, did)
            from .. import takeover, vlanprep

            site_row = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": did})
            managed = tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s AND managed_at IS NOT NULL", {"d": did})
            from .. import pkgmirror

            inet = tx.fetchone("SELECT internet FROM device_intent WHERE device_id = %(d)s", {"d": did})
            mng = plans.mng_port(tx, did)
            # isolation of managed devices (local mode): None = not applicable
            iso = ({"isolated": pkgmirror.isolated(tx, st.settings, did), "internet": bool(inet and inet["internet"])}
                   if managed and st.settings.tunnel.local else None)
            # a managed device gets the site VLANs by itself (reconcile) – the banner only for monitored ones
            vprep = None if managed else vlanprep.status(
                inv, takeover.load_intent(tx, site_row["site_id"]) if site_row and site_row["site_id"] else None)
        ifaces = [{
            "name": i.get("name"), "type": i.get("type"), "running": i.get("running") == "true",
            "disabled": i.get("disabled") == "true", "mac": i.get("mac-address"), "comment": i.get("comment"),
            "link_downs": i.get("link-downs"), "rx_error": i.get("rx-error"), "tx_error": i.get("tx-error"),
        } for i in (inv.get("interfaces") or []) if isinstance(i, dict) and i.get("dynamic") != "true"]
        pinfo = ports.port_info(inv)
        for i in ifaces:
            name = str(i["name"])
            i["port"] = pinfo.get(name)
            i["connected"] = conn.get(name)
            i["anomaly"] = anomaly.get(name)
            if i["port"] is not None and profs:
                try:
                    m = profiles.matching(profs, portcfg.port_state(inv, name), svids)
                except portcfg.PortError:
                    m = None
                i["profile"] = m["name"] if m else None
        return {
            "device": d, "summary": _summary(inv), "modules": modes,
            "packages": {"wifi": packages.wifi_status(inv), "mismatch": packages.version_mismatch(inv),
                         "installed": sorted(packages.installed(inv))} if inv else None,
            "warnings": [{"severity": i.severity, "text": i.text, "source": i.source}
                         for i in ros_versions.issues_for(d.get("ros_version") or "")],
            "interfaces": ifaces,
            "mng_port": mng,
            "bonds": _bonds(inv),
            "site_vlans": vprep,
            "isolation": iso,
            "addresses": inv.get("addresses") or [],
            "vlan_names": portview.vlan_names(inv),
            "neighbors": inv.get("neighbors") or [],
            "vlan": analysis.analyze_vlan(inv).as_dict() if inv else None,
            "ntp": analysis.ntp_status(inv) if inv else None,
            "security": inv.get("hardening") if isinstance(inv.get("hardening"), list) else None,
            "firewall": firewall.analyze(inv) if inv else None,
            "backups": backups, "plans": pl, "commands": cmds, "alerts": dev_alerts,
        }

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def device_update(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    data = await _json(request)
    did = _uuid(request.path_params["device_id"])
    from .. import services

    res = await run_in_threadpool(services.update_device, st.db, tid, did, data, p.user_id, client_ip(request))
    return json_response(res)


def _uplinks(tx, inv: dict) -> set[str]:
    """Ports that lead to management: the STP root port and ports to managed devices."""
    from ..infra import _port_of

    out = {str(p.get("interface")) for p in inv.get("stp_ports") or [] if isinstance(p, dict) and p.get("role") == "root-port"}
    managed = {r["identity"] for r in tx.fetchall("SELECT identity FROM device WHERE identity IS NOT NULL")}
    for n in inv.get("neighbors") or []:
        if isinstance(n, dict) and n.get("identity") in managed:
            out.add(_port_of(n.get("interface")))
    return out


def _bonds(inv: dict) -> list[dict]:
    from .. import bondcfg

    return bondcfg.summarize_bonds(inv) if inv else []


@endpoint(READ)
async def port_get(request: Request, p: Principal, tid: str) -> Response:
    from .. import portcfg

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    port = str(request.path_params["port"])[:64]

    def q():
        with tenant_scope(st.db, tid) as tx:
            inv = inventory.load(tx, did)
            try:
                state = portcfg.port_state(inv, port)
            except portcfg.PortError as e:
                raise NotFound(str(e)) from e
            vlans = sorted({str(v.get("vlan-ids")) for v in inv.get("bridge_vlans") or []
                            if isinstance(v, dict) and str(v.get("vlan-ids", "")).isdigit()}, key=int)
            mode = plans.module_modes(tx, did).get("ports")
            profs = profiles.list_profiles(tx)
            svids = profiles.site_vlans(tx, did)
            match = profiles.matching(profs, state, svids)
            vlans = sorted(set(vlans) | {str(v) for v in svids}, key=int)
            from .. import porttools

            sug = porttools.watchdog_target(tx, inv, did, port) if state.get("poe_watchdog") is not None else None
            return {**state, "known_vlans": vlans, "site_vlans": [str(v) for v in svids],
                    # the emergency access port: shown, never edited here
                    "mng": port == plans.mng_port(tx, did),
                    "uplink": port in _uplinks(tx, inv), "module_mode": mode,
                    "managed": tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s AND managed_at IS NOT NULL",
                                           {"d": did}) is not None,
                    "watchdog_suggest": sug,
                    "profiles": profs, "profile": match["id"] if match else None,
                    "history": porthistory.history(tx, did, port, days=30, limit=20)}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def port_plan(request: Request, p: Principal, tid: str) -> Response:
    """Creates a port change plan; with "apply": true it approves it right away (application with automatic revert)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    port = str(request.path_params["port"])[:64]
    data = await _json(request)
    desired = data.get("desired") if isinstance(data.get("desired"), dict) else {}
    ip = client_ip(request)

    def run():
        from .. import autoapply

        with tenant_scope(st.db, tid) as tx:
            up = _uplinks(tx, inventory.load(tx, did))
        if autoapply.is_managed(st.db, tid, did):
            return _managed_port(st, p, tid, did, {port: desired}, up, ip)
        res = plans.create_port_plan(st.db, tid, did, port, desired, p.user_id, ip, up)
        if data.get("apply"):
            if not p.can(tid, MANAGE):
                raise ServiceError("plán je uložený – schválit ho musí správce tenanta")
            res["command_id"] = plans.approve_plan(st.db, st.settings, tid, res["plan_id"], p.user_id, ip)
        return res

    return json_response(await run_in_threadpool(run), 201)


def _managed_port(st, p: Principal, tid: str, did: str, items: dict[str, dict], up: set[str], ip: str | None) -> dict:
    """Managed device: port VLANs go into the device intent (reconcile), PoE/description/edge via a port plan.
    Both are deployed right away (admin) with automatic revert."""
    from .. import autoapply
    from ..services import kick

    can = p.can(tid, MANAGE)
    vlan = {k: autoapply.split(d)[0] for k, d in items.items()}
    rest = {k: autoapply.split(d)[1] for k, d in items.items()}
    rest = {k: v for k, v in rest.items() if v}
    out: dict = {"managed": True, "warnings": []}
    parts = []
    ap = autoapply.port_vlans(st.db, st.settings, st.box, tid, did, {k: v for k, v in vlan.items() if v}, p.user_id, ip,
                              can_approve=can) if any(vlan.values()) else None
    if ap:
        out["apply"] = ap
        parts.append("VLAN portu podle sítí lokality")
    if rest:
        try:
            res = plans.create_ports_plan(st.db, tid, did, rest, p.user_id, ip, up)
        except ServiceError as e:
            if str(e) != plans.NO_CHANGE:
                raise
            res = None
        if res:
            out.update({k: res[k] for k in ("plan_id", "warnings") if k in res})
            parts.append(res["summary"])
            if can:
                out["command_id"] = plans.approve_plan(st.db, st.settings, tid, res["plan_id"], p.user_id, ip)
                kick(st.db, st.settings, st.box, tid, did)
    if not parts:
        raise ServiceError(plans.NO_CHANGE)
    out["summary"] = "; ".join(parts)
    return out


@endpoint(READ)
async def port_history(request: Request, p: Principal, tid: str) -> Response:
    """Device port history (Port Time Machine), optionally only one port."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    port = request.query_params.get("port") or None
    try:
        days = max(1, min(90, int(request.query_params.get("days", "7"))))
    except ValueError:
        days = 7

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s", {"d": did}):
                raise NotFound("zařízení neexistuje")
            events = porthistory.history(tx, did, port[:100] if port else None, days=days, limit=500)
            if port and request.query_params.get("actions"):
                # the journal of one port including who changed what via the controller
                events = sorted(events + porthistory.actions(tx, did, port[:100], days=days), key=lambda e: e["at"], reverse=True)
            return {"days": days, "port": port, "events": events}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def dhcp_server_view(request: Request, p: Principal, tid: str) -> Response:
    """Leases and static IPs of one DHCP server: vendor, location, notes, address map, conflicts."""
    from .. import leases

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    server = str(request.path_params["server"])[:64]

    def q():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone("SELECT id, site_id, identity, serial FROM device WHERE id = %(d)s", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            inv = inventory.load(tx, did)
            clients = {r["mac"]: r for r in tx.fetchall(
                """SELECT mac, hostname, device, port, ssid, signal, last_seen FROM client
                   WHERE site_id = %(s)s""", {"s": str(d["site_id"])})} if d["site_id"] else {}
            notes = {r["mac"]: r["note"] for r in tx.fetchall("SELECT mac, note FROM client_note WHERE note <> ''")}
            pending = tx.fetchall(
                """SELECT id, status::text AS status, summary, changes->>'mac' AS mac, created_at FROM config_plan
                   WHERE device_id = %(d)s AND module = 'dhcp' AND changes->>'server' = %(s)s
                     AND status IN ('draft', 'queued', 'confirming') ORDER BY id DESC""", {"d": did, "s": server})
            mode = plans.module_modes(tx, did).get("dhcp")
        try:
            view = leases.server_view(inv, server, clients, notes)
        except leases.LeaseError as e:
            raise NotFound(str(e)) from e
        return {**view, "device_id": str(did), "device": d["identity"] or d["serial"], "module_mode": mode,
                "pending": pending, "oui": oui.available()}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def dhcp_lease_plan(request: Request, p: Principal, tid: str) -> Response:
    """Lease change plan; with "apply": true it approves it right away (tenant admin) – application with revert."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    server = str(request.path_params["server"])[:64]
    data = await _json(request)
    desired = data.get("desired") if isinstance(data.get("desired"), dict) else {}
    ip = client_ip(request)

    def run():
        res = plans.create_lease_plan(st.db, tid, did, server, str(data.get("mac") or ""), desired, p.user_id, ip)
        if data.get("apply"):
            if not p.can(tid, MANAGE):
                raise ServiceError("plán je uložený – schválit ho musí správce tenanta")
            res["command_id"] = plans.approve_plan(st.db, st.settings, tid, res["plan_id"], p.user_id, ip)
        return res

    return json_response(await run_in_threadpool(run), 201)


@endpoint(OPERATE)
async def dhcp_network_plan(request: Request, p: Principal, tid: str) -> Response:
    """Plan to change DHCP network settings (DNS, NTP, domain, global DHCP options); with "apply" approves right away."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    server = str(request.path_params["server"])[:64]
    data = await _json(request)
    desired = data.get("desired") if isinstance(data.get("desired"), dict) else {}
    ip = client_ip(request)

    def run():
        res = plans.create_network_plan(st.db, tid, did, server, desired, p.user_id, ip)
        if data.get("apply"):
            if not p.can(tid, MANAGE):
                raise ServiceError("plán je uložený – schválit ho musí správce tenanta")
            res["command_id"] = plans.approve_plan(st.db, st.settings, tid, res["plan_id"], p.user_id, ip)
        return res

    return json_response(await run_in_threadpool(run), 201)


@endpoint(READ)
async def client_dhcp(request: Request, p: Principal, tid: str) -> Response:
    """Which DHCP server serves the client (for a reservation and options directly from the client list)."""
    from .. import leases

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    mac = leases.norm_mac(request.path_params["mac"])
    if not mac:
        raise ServiceError("neplatná MAC adresa")

    def q():
        with tenant_scope(st.db, tid) as tx:
            devs = tx.fetchall("""SELECT id, identity, serial FROM device WHERE site_id = %(s)s
                                  AND state IN ('adopted', 'offline')""", {"s": sid})
            invs = {str(d["id"]): inventory.load(tx, d["id"], ["dhcp_leases", "dhcp_servers", "addresses"]) for d in devs}
            c = tx.fetchone("SELECT ip FROM client WHERE site_id = %(s)s AND mac = %(m)s", {"s": sid, "m": mac})
        found = leases.server_for_client(invs, mac, (c or {}).get("ip"))
        if not found:
            raise NotFound("klienta neobsluhuje žádný DHCP server na spravovaných zařízeních lokality")
        d = next(x for x in devs if str(x["id"]) == found[0])
        with tenant_scope(st.db, tid) as tx:
            fw = inventory.load(tx, d["id"], ["fw_addrlists"])
        lease = leases.client_lease({**invs[found[0]], **fw}, found[1], mac)
        return {"device_id": found[0], "server": found[1], "device": d["identity"] or d["serial"], "mac": mac, "lease": lease}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def client_note(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    data = await _json(request)
    from .. import clientmeta

    fields = {k: data[k] for k in ("note", "label", "icon") if k in data}
    if not fields:
        raise ServiceError("nic ke změně (note, label, icon)")
    res = await run_in_threadpool(clientmeta.set_client, st.db, tid, request.path_params["mac"], fields, p.user_id,
                                  client_ip(request))
    return json_response(res)


@endpoint(READ)
async def client_logos(request: Request, p: Principal, tid: str) -> Response:
    from .. import clientmeta

    st = get_state(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return {"logos": clientmeta.list_logos(tx), "icons": list(clientmeta.ICONS)}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def client_logo(request: Request, p: Principal, tid: str) -> Response:
    """Logo (image) – GET is read by anyone in the tenant, PUT/DELETE technician and up."""
    from .. import clientmeta

    st = get_state(request)
    scope, key = str(request.path_params["scope"]), str(request.path_params["key"])[:200]
    if request.method in ("PUT", "DELETE"):
        if not p.can(tid, OPERATE):
            return _err(403, "nedostatečná oprávnění")
        if request.method == "DELETE":
            await run_in_threadpool(clientmeta.delete_logo, st.db, tid, scope, key, p.user_id, client_ip(request))
            return json_response({"ok": True})
        data = await _json(request, limit=96 * 1024)
        return json_response(await run_in_threadpool(clientmeta.put_logo, st.db, tid, scope, key, data.get("data"),
                                                     p.user_id, client_ip(request)))

    def q():
        with tenant_scope(st.db, tid) as tx:
            return clientmeta.get_logo(tx, scope, key)

    lg = await run_in_threadpool(q)
    if not lg:
        raise NotFound("logo neexistuje")
    # the image by the verified header; nosniff and a sandbox CSP – the browser never runs it as a page
    return Response(lg["data"], media_type=lg["mime"], headers={
        "Cache-Control": "private, max-age=86400", "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox", "Content-Disposition": "inline"})


@endpoint(READ)
async def port_profiles(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    if request.method == "POST":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        return json_response(await run_in_threadpool(profiles.create, st.db, tid, data, p.user_id, client_ip(request)), 201)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return profiles.list_profiles(tx)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def port_profile_update(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    try:
        pid = int(request.path_params["profile_id"])
    except ValueError:
        return _err(404, "profil neexistuje")
    data = await _json(request)
    return json_response(await run_in_threadpool(profiles.update, st.db, tid, pid, data, p.user_id, client_ip(request)))


@endpoint(OPERATE)
async def device_tool(request: Request, p: Principal, tid: str) -> Response:
    """Live tool on the device: ping, traceroute, Wake-on-LAN, cable test, port LED blinking."""
    from .. import porttools

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    return json_response(await run_in_threadpool(porttools.run_tool, st.db, st.box, tid, did,
                                                 str(request.path_params["tool"]), data, p.user_id, client_ip(request)))


@endpoint(OPERATE)
async def ports_bulk(request: Request, p: Principal, tid: str) -> Response:
    """Bulk port edit (settings or profile) on several switches – a plan with revert for each device."""
    from .. import porttools

    st = get_state(request)
    data = await _json(request)
    pid = data.get("profile_id")
    try:
        pid = int(pid) if pid not in (None, "") else None
    except (TypeError, ValueError):
        return _err(400, "neplatný profil")
    desired = data.get("desired") if pid is None else None
    res = await run_in_threadpool(porttools.bulk, st.db, st.settings, tid, data.get("targets") or [], box=st.box,
                                  desired=desired, profile_id=pid, apply=bool(data.get("apply")),
                                  can_manage=p.can(tid, MANAGE), user_id=p.user_id, ip=client_ip(request))
    return json_response({"results": res}, 201)


@endpoint(READ)
async def site_ports_at(request: Request, p: Principal, tid: str) -> Response:
    """Site port state in the past (?t=ISO time): what was different then than now + who was on which port."""
    from datetime import datetime, timedelta, timezone

    from .. import porthistory

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    try:
        when = datetime.fromisoformat(str(request.query_params.get("t") or "").replace("Z", "+00:00"))
    except ValueError:
        raise ServiceError("t musí být čas ve formátu ISO 8601")
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    when = max(min(when, now), now - timedelta(days=90))

    def q():
        with tenant_scope(st.db, tid) as tx:
            return porthistory.at(tx, sid, when)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_ports(request: Request, p: Principal, tid: str) -> Response:
    from .. import porttools

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            from .. import takeover

            it = takeover.load_intent(tx, sid) or {}
            nets = [{"vid": int(n["vlan_id"]), "name": n.get("name"), "subnet": n.get("subnet"), "purpose": n.get("purpose")}
                    for n in it.get("networks") or []]
            return {"devices": porttools.site_ports(tx, sid), "profiles": profiles.list_profiles(tx), "networks": nets}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def device_bond(request: Request, p: Principal, tid: str) -> Response:
    """LACP from selected ports ("lacp") or removing a controller bond ("bond_remove")."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    kind = str(data.get("kind") or "lacp")
    if kind not in ("lacp", "bond_remove"):
        return _err(400, "neznámý druh")
    ip = client_ip(request)

    def run():
        from .. import autoapply

        # a monitored device is only read (LACP in WinBox); a managed one has bonds in its device intent
        if not autoapply.is_managed(st.db, tid, did):
            raise ServiceError(plans.MONITORED)
        return autoapply.bond(st.db, st.settings, st.box, tid, did, kind, data, p.user_id, ip,
                              can_approve=p.can(tid, MANAGE))

    return json_response(await run_in_threadpool(run), 201)


@endpoint(READ)
async def site_rogue(request: Request, p: Principal, tid: str) -> Response:
    """Wi-Fi networks from the site AP scan: spoofed (our SSID from a foreign AP), neighbouring, ours."""
    from .. import rogue

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "POST":
        if not p.can(tid, OPERATE):
            return _err(404, "nenalezeno")
        data = await _json(request)
        if data.get("bssid"):
            if not p.can(tid, MANAGE):
                return _err(403, "označit známé AP smí správce tenanta")
            await run_in_threadpool(rogue.acknowledge, st.db, tid, sid, str(data["bssid"]), bool(data.get("ack", True)),
                                    p.user_id, client_ip(request))
            return json_response({"ok": True})
        did = _uuid(str(data.get("device_id") or ""))
        res = await run_in_threadpool(rogue.scan_device, st.db, st.box, tid, did, p.user_id, client_ip(request))
        return json_response(res, 201)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return rogue.site_list(tx, sid)

    return json_response({"bss": await run_in_threadpool(q)})


@endpoint(MANAGE)
async def port_profile_delete(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    try:
        pid = int(request.path_params["profile_id"])
    except ValueError:
        return _err(404, "profil neexistuje")
    await run_in_threadpool(profiles.delete, st.db, tid, pid, p.user_id, client_ip(request))
    return json_response({"ok": True})


@endpoint(READ)
async def release_notes(request: Request, p: Principal, tid: str) -> Response:
    """What the available update brings – changes relevant to this device."""
    from .. import releases

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone("SELECT ros_version FROM device WHERE id = %(d)s", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            inv = inventory.load(tx, did)
        upd = inv.get("update") if isinstance(inv.get("update"), dict) else {}
        cur = (d["ros_version"] or "").split(" ")[0]
        target = str(upd.get("latest-version") or "")
        if not target or ros_versions.parse(target) <= ros_versions.parse(cur):
            return {"current": cur, "target": None, "versions": [], "relevant": [], "other_count": 0,
                    "complete": False}
        return releases.notes_for(st.db, cur, target, inv)

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def request_backup(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            n = tx.execute("""UPDATE device SET backup_at = NULL, backup_retry_at = NULL
                              WHERE id = %(d)s AND state = 'adopted'""", {"d": did})
            if not n:
                raise ServiceError("zálohu lze vyžádat jen u adoptovaného zařízení")
            audit(tx, "device.backup_requested", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                  ip=client_ip(request))

    await run_in_threadpool(q)
    return json_response({"ok": True, "detail": "záloha proběhne do minuty"})


@endpoint(READ)
async def device_backups_overview(request: Request, p: Principal, tid: str) -> Response:
    """Device backups: customer rules and devices with backup state. PUT = rules, POST = device selection."""
    from .. import devbackup

    st = get_state(request)
    site = request.query_params.get("site")
    sid = _uuid(site) if site else None
    ip = client_ip(request)
    if request.method != "GET":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)

        def w():
            with tenant_scope(st.db, tid) as tx:
                if request.method == "PUT":
                    devbackup.set_policy(tx, tid, data, p.user_id, ip)
                else:
                    ids = [str(_uuid(x)) for x in (data.get("device_ids") or [])]
                    devbackup.select(tx, tid, ids, bool(data.get("enabled")), p.user_id, ip)

        await run_in_threadpool(w)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return devbackup.overview(tx, st.db, tid, sid, st.settings.backup.keep)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def device_backup_versions(request: Request, p: Principal, tid: str) -> Response:
    from .. import devbackup

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            return {"versions": devbackup.versions(tx, did)}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def backup_diff(request: Request, p: Principal, tid: str) -> Response:
    """Diff of a backup against the previous one – passwords are hidden in the diff."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    bid = _int(request.path_params["backup_id"], 0, 0, 2**62)

    against = request.query_params.get("against") or "previous"

    def q():
        with tenant_scope(st.db, tid) as tx:
            if against == "latest":
                # what a revert to this version would change: current (newest) → selected version
                last = tx.fetchone("SELECT id FROM device_backup WHERE device_id = %(d)s ORDER BY id DESC LIMIT 1", {"d": did})
                cur = backup.load_text(tx, st.box, did, last["id"]) if last else ""
                sel = backup.load_text(tx, st.box, did, bid)
                audit(tx, "device.backup_diff", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                      after={"backup_id": bid, "against": "latest"}, ip=client_ip(request))
                return {"diff": backup.diff(cur, sel, names=("aktuální", "vybraná verze")) if last and last["id"] != bid else "",
                        "latest_id": last["id"] if last else None}
            prev = tx.fetchone("""SELECT id FROM device_backup WHERE device_id = %(d)s AND id < %(b)s
                                  ORDER BY id DESC LIMIT 1""", {"d": did, "b": bid})
            new = backup.load_text(tx, st.box, did, bid)
            old = backup.load_text(tx, st.box, did, prev["id"]) if prev else ""
            audit(tx, "device.backup_diff", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                  after={"backup_id": bid}, ip=client_ip(request))
        return {"diff": backup.diff(old, new), "previous_id": prev["id"] if prev else None}

    try:
        return json_response(await run_in_threadpool(q))
    except backup.BackupError as e:
        return _err(404, str(e))


@endpoint(MANAGE)
async def backup_download(request: Request, p: Principal, tid: str) -> Response:
    """Full export including passwords – tenant_admin only, always audited."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    bid = _int(request.path_params["backup_id"], 0, 0, 2**62)

    def q():
        with tenant_scope(st.db, tid) as tx:
            text = backup.load_text(tx, st.box, did, bid)
            serial = tx.fetchone("SELECT serial FROM device WHERE id = %(d)s", {"d": did})["serial"]
            audit(tx, "device.backup_download", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                  after={"backup_id": bid}, ip=client_ip(request))
        return text, serial

    try:
        text, serial = await run_in_threadpool(q)
    except backup.BackupError as e:
        return _err(404, str(e))
    return Response(text, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{serial}-{bid}.rsc"'})


RESTORE_PW = re.compile(r"^[\x21-\x7e]{10,64}$")


@endpoint(MANAGE)
async def backup_restore_script(request: Request, p: Principal, tid: str) -> Response:
    """A backup as a script for a restore after a reset (backup.restore_script) – each command protected, the admin
    password set at the end. Contains passwords like the export: tenant_admin only, always audited (without the password)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    bid = _int(request.path_params["backup_id"], 0, 0, 2**62)
    data = await _json(request)
    pw = str((data or {}).get("admin_password") or "")
    if not RESTORE_PW.fullmatch(pw):
        return _err(400, "heslo pro admin po obnově: 10–64 znaků bez mezer a diakritiky")

    def q():
        with tenant_scope(st.db, tid) as tx:
            text = backup.load_text(tx, st.box, did, bid)
            d = tx.fetchone("""SELECT d.serial, d.identity, b.taken_at FROM device d JOIN device_backup b ON b.device_id = d.id
                               WHERE d.id = %(d)s AND b.id = %(b)s""", {"d": did, "b": bid})
            audit(tx, "device.backup_restore_script", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                  after={"backup_id": bid}, ip=client_ip(request))
        return backup.restore_script(text, identity=d["identity"] or d["serial"], serial=d["serial"],
                                     taken_at=d["taken_at"].strftime("%Y-%m-%d %H:%M UTC"), admin_password=pw), d["serial"]

    try:
        script, serial = await run_in_threadpool(q)
    except backup.BackupError as e:
        return _err(404, str(e))
    return Response(script, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="obnova-{serial}-{bid}.rsc"',
                             "Cache-Control": "no-store"})


@endpoint(READ)
async def vlan_migration(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    target = request.query_params.get("target") or None

    def q():
        with tenant_scope(st.db, tid) as tx:
            inv = inventory.load(tx, did)
        if not inv:
            raise ServiceError("inventura zatím neproběhla")
        return {"analysis": analysis.analyze_vlan(inv).as_dict(),
                "plan": analysis.plan_vlan_migration(inv, target).as_dict()}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def metrics(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 400)
    iface = request.query_params.get("interface")

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                """SELECT hour, name, rx_bps_avg, tx_bps_avg, rx_bps_max, tx_bps_max,
                          rx_errors, tx_errors, link_downs
                   FROM interface_hourly WHERE device_id = %(d)s
                     AND hour > now() - make_interval(hours => %(h)s)
                     AND (%(i)s::text IS NULL OR name = %(i)s)
                   ORDER BY name, hour""", {"d": did, "h": hours, "i": iface})

    return json_response(await run_in_threadpool(q))


# physical ports for the "whole device" sum (without bridge/vlan – those would count the traffic twice)
PHYS_PORT_RE = "^(ether|sfp|combo|qsfp)"

TRAFFIC_5M = """
WITH s AS (
  SELECT at, name,
         rx_bytes - lag(rx_bytes) OVER w AS drx, tx_bytes - lag(tx_bytes) OVER w AS dtx,
         rx_errors - lag(rx_errors) OVER w AS dre, tx_errors - lag(tx_errors) OVER w AS dte,
         rx_drops - lag(rx_drops) OVER w AS ddr, tx_drops - lag(tx_drops) OVER w AS ddt,
         extract(epoch FROM at - lag(at) OVER w)::float AS secs
  FROM interface_sample
  WHERE device_id = %(d)s AND (name = %(i)s OR (%(i)s = '*' AND name ~ %(re)s))
    AND at > now() - make_interval(hours => %(h)s) - interval '10 minutes'
  WINDOW w AS (PARTITION BY name ORDER BY at)
)
SELECT at AS t,
       round(sum(drx * 8 / secs))::bigint AS rx, round(sum(dtx * 8 / secs))::bigint AS tx,
       sum(greatest(coalesce(dre, 0), 0))::bigint AS rx_err, sum(greatest(coalesce(dte, 0), 0))::bigint AS tx_err,
       sum(greatest(coalesce(ddr, 0), 0))::bigint AS rx_drop, sum(greatest(coalesce(ddt, 0), 0))::bigint AS tx_drop
FROM s
WHERE secs > 0 AND secs < 3600 AND drx >= 0 AND dtx >= 0
GROUP BY at ORDER BY at
"""

TRAFFIC_1H = """
SELECT hour AS t, sum(rx_bps_avg)::bigint AS rx, sum(tx_bps_avg)::bigint AS tx,
       sum(rx_bps_max)::bigint AS rx_max, sum(tx_bps_max)::bigint AS tx_max,
       sum(rx_errors)::bigint AS rx_err, sum(tx_errors)::bigint AS tx_err,
       sum(rx_drops)::bigint AS rx_drop, sum(tx_drops)::bigint AS tx_drop
FROM interface_hourly
WHERE device_id = %(d)s AND (name = %(i)s OR (%(i)s = '*' AND name ~ %(re)s))
  AND hour > now() - make_interval(hours => %(h)s)
GROUP BY hour ORDER BY hour
"""


@endpoint(READ)
async def traffic(request: Request, p: Principal, tid: str) -> Response:
    """Traffic, errors and dropped packets for the chart. interface=port name, or * = sum of the physical ports.
    Up to 48 h from 5-min samples, longer from hourly aggregates (+ peaks)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 400)
    iface = str(request.query_params.get("interface") or "*")[:100]

    def q():
        with tenant_scope(st.db, tid) as tx:
            sql, res = (TRAFFIC_5M, "5m") if hours <= 48 else (TRAFFIC_1H, "1h")
            rows = tx.fetchall(sql, {"d": did, "i": iface, "h": hours, "re": PHYS_PORT_RE})
            return {"interface": iface, "resolution": res, "points": rows}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def port_errors(request: Request, p: Principal, tid: str) -> Response:
    """Hourly series of one port's errors by kind (Ports section)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    hours = _int(request.query_params.get("hours"), 48, 1, 24 * 60)
    iface = str(request.query_params.get("interface") or "")[:100]

    def q():
        from .. import porthealth

        with tenant_scope(st.db, tid) as tx:
            return {"interface": iface, "hours": hours, "points": porthealth.history(tx, did, iface, hours)}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_links(request: Request, p: Principal, tid: str) -> Response:
    """The site's wireless links with the state now, the normal and the rating."""
    from .. import wlink

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    if request.method == "POST":
        # a manually watched segment over an unmanaged device: {a_device, a_iface, b_device}
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)

        def w():
            with tenant_scope(st.db, tid) as tx:
                return wlink.watch(tx, tid, sid, _uuid(str(data.get("a_device") or "")), str(data.get("a_iface") or "?"),
                                   _uuid(str(data.get("b_device") or "")), p.user_id, client_ip(request))

        await run_in_threadpool(w)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return {"links": wlink.site_links(tx, sid)}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_ext(request: Request, p: Principal, tid: str) -> Response:
    """The site's foreign devices (read-only via airOS): list, links and findings. POST adds another:
    airOS {kind, address, username, password, fingerprint} – the certificate fingerprint must be confirmed (see /ext/probe);
    SNMP {kind: "snmp", address, password: community, snmp_version: 1|2, template_id}."""
    from .. import extdev

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "POST":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        out = await run_in_threadpool(lambda: extdev.add(
            st.db, st.box, tid, sid, data.get("kind"), data.get("address"), data.get("username"), data.get("password"),
            data.get("fingerprint"), snmp_version=data.get("snmp_version"), template_id=data.get("template_id"),
            user_id=p.user_id, ip=client_ip(request), settings=st.settings))
        return json_response({"ok": True, **out})

    def q():
        with tenant_scope(st.db, tid) as tx:
            return extdev.site_view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_ext_probe(request: Request, p: Principal, tid: str) -> Response:
    """Test before adding: without `fingerprint` it returns the certificate fingerprint for confirmation (the password is
    not sent), with it it logs in and returns what is at the address."""
    from .. import extdev

    data = await _json(request)
    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if data.get("kind") == "snmp":
        # SNMP: what is at the address, which template fits and what it would return by it
        return json_response(await run_in_threadpool(lambda: extdev.probe_snmp(
            st.db, data.get("address"), data.get("password"), data.get("snmp_version"), data.get("template_id"),
            tenant_id=tid, site_id=sid, settings=st.settings)))
    return json_response(await run_in_threadpool(lambda: extdev.probe(
        data.get("kind"), data.get("address"), data.get("username"), data.get("password"), data.get("fingerprint"),
        db=st.db, tenant_id=tid, site_id=sid, settings=st.settings)))


@endpoint(MANAGE)
async def ext_device(request: Request, p: Principal, tid: str) -> Response:
    """PUT {username?, password?, fingerprint?} = access change / accepting a new certificate; DELETE = remove."""
    from .. import extdev

    st = get_state(request)
    eid = _uuid(request.path_params["ext_id"])
    if request.method == "DELETE":
        def rm():
            with tenant_scope(st.db, tid) as tx:
                extdev.remove(tx, tid, eid, user_id=p.user_id, ip=client_ip(request))

        await run_in_threadpool(rm)
        return json_response({"ok": True})
    data = await _json(request)
    return json_response(await run_in_threadpool(lambda: extdev.update(
        st.db, st.box, tid, eid, username=data.get("username"), password=data.get("password"),
        fingerprint=data.get("fingerprint"), snmp_version=data.get("snmp_version"), template_id=data.get("template_id"),
        user_id=p.user_id, ip=client_ip(request), settings=st.settings)))


@endpoint(READ)
async def site_ext_link(request: Request, p: Principal, tid: str) -> Response:
    """Link card of foreign devices: both ends, findings, signal course."""
    from .. import extdev

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    key = request.path_params["key"]
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 30)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return extdev.link_detail(tx, sid, key, hours)

    out = await run_in_threadpool(q)
    if out is None:
        raise NotFound("spoj neexistuje")
    return json_response(out)


@endpoint(READ)
async def link_detail(request: Request, p: Principal, tid: str) -> Response:
    """Link card: measurement course, deviation periods. PUT {muted} = do not report alerts (only with the manage right)."""
    from .. import wlink

    st = get_state(request)
    lid = _uuid(request.path_params["link_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 30)
    if request.method == "DELETE":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")

        def rm():
            with tenant_scope(st.db, tid) as tx:
                return wlink.unwatch(tx, tid, lid, p.user_id, client_ip(request))

        if not await run_in_threadpool(rm):
            raise NotFound("hlídaný úsek neexistuje")
        return json_response({"ok": True})
    if request.method == "PUT":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)

        def w():
            with tenant_scope(st.db, tid) as tx:
                return wlink.set_muted(tx, tid, lid, bool(data.get("muted")), p.user_id, client_ip(request))

        if not await run_in_threadpool(w):
            raise NotFound("spoj neexistuje")

    def q():
        with tenant_scope(st.db, tid) as tx:
            return wlink.detail(tx, lid, hours)

    out = await run_in_threadpool(q)
    if out is None:
        raise NotFound("spoj neexistuje")
    return json_response(out)


@endpoint(READ)
async def site_unmanaged(request: Request, p: Principal, tid: str) -> Response:
    """Ports with an unmanaged switch / foreign segment. PUT …/{id} {approved, note} = approve (do not report)."""
    from .. import unmanaged

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "PUT":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        uid = _uuid(request.path_params["unmanaged_id"])

        def w():
            with tenant_scope(st.db, tid) as tx:
                return unmanaged.approve(tx, tid, uid, bool(data.get("approved")), data.get("note"), p.user_id,
                                         client_ip(request))

        if not await run_in_threadpool(w):
            raise NotFound("záznam neexistuje")

    def q():
        with tenant_scope(st.db, tid) as tx:
            return {"ports": unmanaged.site_list(tx, sid)}

    return json_response(await run_in_threadpool(q))


# --- site: NTP policy, plans, topology ------------------------------------------


@endpoint(READ)
async def site_ntp_policy(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    module = request.path_params.get("module", "ntp")
    if module not in ("ntp", "dhcp_snooping"):
        return _err(404, "neznámá politika")
    if request.method == "POST":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        pol = await run_in_threadpool(plans.set_site_policy, st.db, tid, sid, module, data, p.user_id,
                                      client_ip(request))
        return json_response(pol)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return plans.get_site_policy(tx, sid, module)

    return json_response({"policy": await run_in_threadpool(q)})


@endpoint(OPERATE)
async def generate_plans(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    module = request.path_params["module"]
    if module == "dhcp_snooping":
        out = await run_in_threadpool(plans.generate_snooping_plans, st.db, tid, sid, p.user_id, client_ip(request))
        return json_response(out)
    if module != "ntp":
        return _err(400, "plány lokality jsou jen pro NTP a DHCP snooping")
    out = await run_in_threadpool(plans.generate_ntp_plans, st.db, tid, sid, p.user_id, client_ip(request))
    return json_response(out)


@endpoint(READ)
async def site_networks(request: Request, p: Principal, tid: str) -> Response:
    """Site networks (VLANs, subnets, DHCP), bridge settings and the DHCP snooping analysis."""
    from .. import dhcpguard

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            snoop, devs, invs = plans.site_snooping(tx, sid)
            modes = {str(d["id"]): plans.module_modes(tx, d["id"]).get("dhcp_snooping") for d in devs}
        for item in snoop["devices"]:
            item["module_mode"] = modes.get(item["device_id"])
            item.pop("apply", None)
            item.pop("revert", None)
        return {**dhcpguard.site_networks(devs, invs), "snooping": snoop}

    return json_response(await run_in_threadpool(q))


# --- IPAM: Klienti → Adresy (maketa 40) ------------------------------------------------------------------

@endpoint(READ)
async def site_ipam(request: Request, p: Principal, tid: str) -> Response:
    """Site subnets and the addresses of the selected subnet (?cidr=)."""
    from .. import addrplan

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    cidr = request.query_params.get("cidr") or None

    def q():
        with tenant_scope(st.db, tid) as tx:
            return addrplan.site_view(tx, sid, cidr)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def tenant_ipam(request: Request, p: Principal, tid: str) -> Response:
    """Subnets of all sites, the customer plan and overlaps; with ?q= searching an IP / MAC / name."""
    from .. import addrplan

    st = get_state(request)
    q_ = request.query_params.get("q")

    def q():
        with tenant_scope(st.db, tid) as tx:
            return {"results": addrplan.search(tx, q_)} if q_ is not None else addrplan.tenant_view(tx)

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def ipam_reserve_add(request: Request, p: Principal, tid: str) -> Response:
    from .. import addrplan

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return addrplan.add_reserve(tx, tid, sid, data, p.user_id, client_ip(request))

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def ipam_reserve_del(request: Request, p: Principal, tid: str) -> Response:
    from .. import addrplan

    st = get_state(request)
    rid = _uuid(request.path_params["rid"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            addrplan.del_reserve(tx, tid, rid, p.user_id, client_ip(request))
        return {"ok": True}

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def ipam_subnet_add(request: Request, p: Principal, tid: str) -> Response:
    """A subnet only for the records (site in the path) or the customer plan (without a site)."""
    from .. import addrplan

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"]) if "site_id" in request.path_params else None
    data = await _json(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return addrplan.add_subnet(tx, tid, sid, data, p.user_id, client_ip(request))

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def ipam_subnet_del(request: Request, p: Principal, tid: str) -> Response:
    from .. import addrplan

    st = get_state(request)
    nid = _uuid(request.path_params["nid"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            addrplan.del_subnet(tx, tid, nid, p.user_id, client_ip(request))
        return {"ok": True}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def plan_list(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    status = request.query_params.get("status", "draft")

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                """SELECT pl.id, pl.module, pl.summary, pl.changes, pl.script, pl.status, pl.created_at, pl.cmd_check,
                          d.id AS device_id, d.serial, d.identity, s.name AS site, di.mng_port
                   FROM config_plan pl JOIN device d ON d.id = pl.device_id LEFT JOIN site s ON s.id = d.site_id
                        LEFT JOIN device_intent di ON di.device_id = d.id
                   WHERE pl.status::text = %(s)s ORDER BY pl.id DESC LIMIT 200""", {"s": status})

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def plan_status(request: Request, p: Principal, tid: str) -> Response:
    """State of the selected plans (the "Applying changes…" indicator after saving)."""
    st = get_state(request)
    ids = [int(x) for x in str(request.query_params.get("ids") or "").split(",")[:50] if x.isdigit()]

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                """SELECT pl.id, pl.status::text AS status, coalesce(d.identity, d.serial) AS device, pl.guard
                   FROM config_plan pl JOIN device d ON d.id = pl.device_id WHERE pl.id = ANY(string_to_array(%(i)s, ',')::bigint[])""",
                {"i": ",".join(map(str, ids))})

    from .. import guard

    # guard: what the safeguard sees behind the device (waiting for whom, why it does not confirm)
    return json_response([dict(r, guard_note=guard.note(r["guard"])) for r in await run_in_threadpool(q)] if ids else [])


@endpoint(MANAGE)
async def plan_approve(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    pid = _int(request.path_params["plan_id"], 0, 0, 2**62)
    # {"danger_ok": true} = the person saw the dangerous steps in the preview and confirmed them
    raw = await request.body()
    data = await _json(request) if raw.strip() else {}
    cid = await run_in_threadpool(plans.approve_plan, st.db, st.settings, tid, pid, p.user_id, client_ip(request),
                                  data.get("danger_ok") is True)
    from ..services import kick_for_command

    await run_in_threadpool(kick_for_command, st.db, st.settings, st.box, tid, cid)
    return json_response({"ok": True, "command_id": cid})


@endpoint(OPERATE)
async def plan_check(request: Request, p: Principal, tid: str) -> Response:
    """Checking a plan's commands against the device console dictionary (cmdcheck.py) – read-only, nothing is sent."""
    from .. import cmdcheck

    st = get_state(request)
    pid = _int(request.path_params["plan_id"], 0, 0, 2**62)
    return json_response(await run_in_threadpool(cmdcheck.check_plan, st.db, tid, pid, st.box))


@endpoint(OPERATE)
async def plan_discard(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    pid = _int(request.path_params["plan_id"], 0, 0, 2**62)
    await run_in_threadpool(plans.discard_plan, st.db, tid, pid, p.user_id, client_ip(request))
    return json_response({"ok": True})


def build_topology(devices: list[dict], invs: dict[str, dict]) -> dict:
    """Nodes = site devices, edges = MNDP/LLDP neighbours paired by MAC
    or identity. Unknown neighbours are separate nodes (unmanaged devices)."""
    mac_owner: dict[str, str] = {}
    ident_owner: dict[str, str] = {}
    for d in devices:
        did = str(d["id"])
        for i in invs.get(did, {}).get("interfaces") or []:
            if isinstance(i, dict) and i.get("mac-address"):
                mac_owner[str(i["mac-address"]).upper()] = did
        if d.get("identity"):
            ident_owner[str(d["identity"])] = did
    nodes = [{"id": str(d["id"]), "label": d.get("identity") or d["serial"], "managed": True,
              "state": d.get("state"), "model": d.get("model")} for d in devices]
    unknown: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    for d in devices:
        a = str(d["id"])
        for n in invs.get(a, {}).get("neighbors") or []:
            if not isinstance(n, dict):
                continue
            mac = str(n.get("mac-address", "")).upper()
            b = mac_owner.get(mac) or ident_owner.get(str(n.get("identity", "")))
            if not b:
                key = mac or str(n.get("identity"))
                b = f"ext:{key}"
                unknown.setdefault(b, {"id": b, "label": n.get("identity") or mac, "managed": False,
                                       "model": n.get("board") or n.get("platform"), "address": n.get("address"),
                                       "platform": n.get("platform"), "version": n.get("version")})
            if b == a:
                continue
            local_if = str(n.get("interface", "")).split(",")[0]
            k = tuple(sorted((a, b)))
            e = edges.setdefault(k, {"a": k[0], "b": k[1], "ports": {}})
            e["ports"][a] = local_if
            if n.get("interface-name"):
                e["ports"].setdefault(b, n.get("interface-name"))
    return {"nodes": nodes + list(unknown.values()), "edges": list(edges.values())}


@endpoint(READ)
async def topology(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            from .. import infra

            # the same settled tree as the Site map (infra_state)
            return infra.topology_view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_clients(request: Request, p: Principal, tid: str) -> Response:
    from .. import clientmeta, clients

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    history = request.query_params.get("history") == "1"
    when = None
    if request.query_params.get("at"):
        import datetime as dt

        try:
            when = dt.datetime.fromisoformat(str(request.query_params["at"]).replace("Z", "+00:00"))
        except ValueError:
            return _err(400, "neplatný čas")
        if when.tzinfo is None:
            when = when.replace(tzinfo=dt.timezone.utc)

    def q():
        with tenant_scope(st.db, tid) as tx:
            if when is not None:
                # the state at a given moment (by client sessions)
                return clientmeta.annotate(tx, [dict(r) for r in clients.at(tx, sid, when)])
            if history:
                return clientmeta.annotate(tx, [dict(r) for r in clients.history(
                    tx, sid, _int(request.query_params.get("days"), 30, 1, 90))])
            devs = tx.fetchall("""SELECT id, serial, identity, role::text AS role FROM device
                                  WHERE site_id = %(s)s AND state IN ('adopted', 'offline')""", {"s": sid})
            invs = {str(d["id"]): inventory.load(tx, d["id"], clients.SECTIONS) for d in devs}
            seen = {r["mac"]: r for r in tx.fetchall(
                "SELECT mac, first_seen, last_seen FROM client WHERE site_id = %(s)s", {"s": sid})}
            out = clients.correlate(devs, invs, clients.site_hints(tx, sid))
            clientmeta.annotate(tx, out)
        for c in out:
            h = seen.get(c["mac"])
            c["first_seen"] = h["first_seen"] if h else None
            c["last_seen"] = h["last_seen"] if h else None
            c["online"] = True
        return out

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_clients_timeline(request: Request, p: Principal, tid: str) -> Response:
    """Number of connected clients over time (total and Wi-Fi) – the basis for time travel."""
    from .. import clients

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 90)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return clients.timeline(tx, sid, hours)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_availability(request: Request, p: Principal, tid: str) -> Response:
    """Availability of the site's devices over the last N days (from offline alerts)."""
    from .. import baseline

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    days = _int(request.query_params.get("days"), 30, 1, 90)

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return baseline.availability(tx, sid, days)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_timeline(request: Request, p: Principal, tid: str) -> Response:
    """Site timeline: alerts, ports, clients, Wi-Fi, changes and interventions on one axis."""
    import datetime as dt
    import re

    from .. import timeline

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    qp = request.query_params
    hours = _int(qp.get("hours"), 24, 1, timeline.MAX_HOURS)
    until = None
    if qp.get("until"):
        try:
            until = dt.datetime.fromisoformat(str(qp["until"]).replace("Z", "+00:00"))
        except ValueError:
            raise ServiceError("until: čas ve tvaru ISO 8601") from None
        if until.tzinfo is None:
            until = until.replace(tzinfo=dt.timezone.utc)
    elif qp.get("back"):
        # a timeline segment `back` hours back from now (the scrolling timeline loads by days)
        until = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=_int(qp.get("back"), 0, 0, timeline.MAX_HOURS))
    minutes = _int(qp.get("minutes"), 0, 0, timeline.MAX_HOURS * 60)
    cats = {c for c in str(qp.get("cats") or "").split(",") if c} or None
    device = _uuid(qp["device"]) if qp.get("device") else None
    mac = str(qp.get("mac") or "").upper() or None
    if mac and not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", mac):
        raise ServiceError("mac: neplatná adresa")
    # the scrolling timeline asks for a whole day at once (thinned evenly above the limit, see timeline.thin)
    limit = _int(qp.get("limit"), timeline.LIMIT, 1, timeline.MAX_LIMIT)

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return timeline.events(tx, sid, hours=hours, minutes=minutes or None, until=until, cats=cats,
                                   device_id=device, mac=mac, limit=limit)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_traffic(request: Request, p: Principal, tid: str) -> Response:
    """Traffic by client (NetFlow from the gateway): sums, hourly series, clients, peers, services."""
    from .. import flow

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 30)
    client = request.query_params.get("client") or None

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            qp = request.query_params
            out = flow.site_traffic(tx, sid, hours, client, start=qp.get("from") or None, end=qp.get("to") or None,
                                    group=_uuid(qp["group"]) if qp.get("group") else None,
                                    devices=[_uuid(x) for x in qp["dev"].split(",")[:50] if x] if qp.get("dev") else None,
                                    names=p.can(tid, MANAGE))        # destination names are more sensitive than addresses: admin only
            row = tx.fetchone("SELECT flow_conf FROM site WHERE id = %(s)s", {"s": sid})
            out["retention_days"] = flow.conf(row["flow_conf"], st.settings.flow.retention_days)["keep_days"]
            if client and out["audit_views"]:
                # who viewed which client's traffic – protects both the admin and the customer
                audit(tx, "flow.view_client", tenant_id=tid, user_id=p.user_id, target=f"site:{sid}",
                      after={"client": out["client"], "hours": hours}, ip=client_ip(request))
        return out

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_port_traffic(request: Request, p: Principal, tid: str) -> Response:
    """Traffic on the ports of selected site devices for a timeline segment (Traffic section)."""
    from .. import portstats

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    qp = request.query_params
    devs = [_uuid(x) for x in qp["dev"].split(",")[:50] if x] if qp.get("dev") else None

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return portstats.site_ports(tx, sid, qp.get("from") or None, qp.get("to") or None, devs)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_port_detail(request: Request, p: Principal, tid: str) -> Response:
    """One port from the Traffic table: the series in the segment and the clients on the port with volume from the flows."""
    from .. import portstats

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    qp = request.query_params
    did = _uuid(qp.get("device"))
    port = str(qp.get("port") or "")[:100]
    if not port:
        raise ServiceError("chybí port")

    def q():
        with tenant_scope(st.db, tid) as tx:
            return portstats.port_detail(tx, sid, did, port, qp.get("from") or None, qp.get("to") or None)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def device_flow(request: Request, p: Principal, tid: str) -> Response:
    """Enable / disable sending flows (NetFlow) from the gateway to the controller."""
    from .. import flow
    from ..services import kick

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    if not isinstance(data.get("enabled"), bool):
        raise ServiceError("enabled: true | false")
    out = await run_in_threadpool(flow.set_enabled, st.db, tid, did, data["enabled"], p.user_id, client_ip(request))
    kick(st.db, st.settings, st.box, tid, did)
    return json_response(out)


@endpoint(READ)
async def site_security(request: Request, p: Principal, tid: str) -> Response:
    """Site security check: findings and device scores, accounts without two-factor authentication."""
    from .. import seccheck

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return seccheck.site_check(tx, tid, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_dash(request: Request, p: Principal, tid: str) -> Response:
    """Site overview: gateway and link, internet latency, the busiest APs and clients, what is being watched."""
    from .. import dash

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 24 * 30)

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return dash.site_dash(tx, sid, hours)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_wan_scenario(request: Request, p: Principal, tid: str) -> Response:
    """Multi-link scenario (wanscen.py): the gateway's links and networks, the stored scenario, the state of the scenario's links and probes."""
    from .. import wanscen

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            return wanscen.state(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_wan_plan(request: Request, p: Principal, tid: str) -> Response:
    """Preview (`preview: true`) or deployment plan of the scenario {config}; `action: remove` = remove the scenario,
    `action: test, tag: wanN` = failover test. The plan goes through approval with automatic revert."""
    from .. import wanscen

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    act = data.get("action") or "apply"
    ip = client_ip(request)
    if act == "remove":
        out = await run_in_threadpool(wanscen.remove_plan, st.db, tid, sid, p.user_id, ip)
    elif act == "test":
        out = await run_in_threadpool(wanscen.test_plan, st.db, tid, sid, data.get("tag"), p.user_id, ip)
    elif act == "apply":
        out = await run_in_threadpool(wanscen.plan, st.db, tid, sid, data.get("config"), p.user_id, ip,
                                      bool(data.get("preview")))
    else:
        raise ServiceError("neznámá akce")
    return json_response(out, 200 if data.get("preview") else 201)


@endpoint(READ)
async def site_wan(request: Request, p: Principal, tid: str) -> Response:
    """Internet links and routing of the site gateway (wanconf.py): links, selection method, who goes where, probes,
    findings. Only reads from the gateway inventory, sends nothing to the device."""
    from .. import wanconf

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            gw = tx.fetchone(
                """SELECT id, coalesce(nullif(identity, ''), serial) AS name, ros_version, inventory_at, inventory_full_at
                   FROM device
                   WHERE site_id = %(s)s AND role = 'gateway' AND state IN ('adopted', 'offline')
                   ORDER BY created_at LIMIT 1""", {"s": sid})
            if not gw:
                return {"gateway": None, "analysis": None}
            inv = inventory.load(tx, gw["id"], wanconf.SECTIONS)
        return {"gateway": {"id": str(gw["id"]), "name": gw["name"], "version": gw["ros_version"],
                            "inventory_at": gw["inventory_at"], "config_at": gw["inventory_full_at"]},
                "analysis": wanconf.analyze(inv)}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_infra_at(request: Request, p: Principal, tid: str) -> Response:
    """Site state in the past (?at=ISO time) for scrolling the timeline of the map."""
    import datetime as dt

    from .. import timeline

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    try:
        at = dt.datetime.fromisoformat(str(request.query_params.get("at") or "").replace("Z", "+00:00"))
    except ValueError:
        raise ServiceError("at: čas ve tvaru ISO 8601") from None
    if at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    now = dt.datetime.now(dt.timezone.utc)
    at = max(min(at, now), now - dt.timedelta(hours=timeline.MAX_HOURS))

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return timeline.state_at(tx, sid, at)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def client_search(request: Request, p: Principal, tid: str) -> Response:
    """Searching for a client in all sites of the tenant (history, MAC/IP/name)."""
    from .. import clients

    st = get_state(request)
    q = str(request.query_params.get("q") or "")[:64]

    def run():
        with tenant_scope(st.db, tid) as tx:
            return clients.search(tx, q)

    return json_response(await run_in_threadpool(run))


@endpoint(READ)
async def site_wifi(request: Request, p: Principal, tid: str) -> Response:
    from .. import wifi

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            devs = tx.fetchall("""SELECT id, serial, identity FROM device
                                  WHERE site_id = %(s)s AND state IN ('adopted', 'offline')""", {"s": sid})
            invs = {str(d["id"]): inventory.load(tx, d["id"]) for d in devs}
            from .. import ptmp

            bb = ptmp.backbone(tx, sid)
        return wifi.site_wifi(devs, invs, bb)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_infra(request: Request, p: Principal, tid: str) -> Response:
    from .. import infra

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            return infra.site_view(tx, sid)

    return json_response(await run_in_threadpool(q))


def tenant_uplinks(tx, tid=None) -> dict[str, dict]:
    """For each device: what it is connected to (the parent and its port), through which of its ports and the link speed –
    like the "Uplink" and "Parent Device" columns in UniFi. The tree from infra.site_infra per site."""
    from .. import infra

    devs = tx.fetchall("""SELECT id, site_id, serial, identity, model, role::text AS role, state::text AS state, ros_version
                          FROM device WHERE site_id IS NOT NULL AND state IN ('adopted', 'offline', 'provisioning')""")
    by_site: dict[str, list] = {}
    for d in devs:
        by_site.setdefault(str(d["site_id"]), []).append(d)
    out: dict[str, dict] = {}
    for site_devs in by_site.values():
        invs = {str(d["id"]): inventory.load(tx, d["id"], ["interfaces", "neighbors", "ethernet_monitor", "stp_bridges",
                                                          "bridges", "routes_default", "dhcp_client"])
                for d in site_devs}
        # the same memory as the site map – otherwise the uplink column would jump even though the map holds
        tree = infra.site_infra(site_devs, invs, infra.load_state(tx, site_devs[0]["site_id"]))
        nodes = {n["id"]: n for n in tree["nodes"]}
        for n in tree["nodes"]:
            if n.get("kind") == "hub" or n["id"] not in invs:
                continue
            par = nodes.get(n["parent"]) if n["parent"] else None
            rate = None
            if n["uplink_port"]:
                mon = next((m for m in invs[n["id"]].get("ethernet_monitor") or []
                            if isinstance(m, dict) and m.get("name") == n["uplink_port"]), {})
                rate = mon.get("rate")
            out[n["id"]] = {
                "parent_id": par["id"] if par and par.get("kind") != "hub" else None,
                "parent_label": (par["label"] if par else None),
                "parent_port": n["parent_port"], "uplink_port": n["uplink_port"], "rate": rate,
                "wan": bool(n.get("wans")) and not par,
            }
    return out


@endpoint(READ)
async def uplinks(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tenant_uplinks(tx)

    return json_response(await run_in_threadpool(q))




@endpoint(READ)
async def site_stp(request: Request, p: Principal, tid: str) -> Response:
    from .. import stp

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            devs = tx.fetchall("""SELECT id, serial, identity FROM device
                                  WHERE site_id = %(s)s AND state IN ('adopted', 'offline')""", {"s": sid})
            invs = {str(d["id"]): inventory.load(tx, d["id"]) for d in devs}
        return stp.site_stp(devs, invs)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_upgrade(request: Request, p: Principal, tid: str) -> Response:
    """GET: order preview and the last jobs; POST (MANAGE): starts a staged update."""
    from .. import autoupdate, upgrades

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "POST":
        if not p.can(tid, MANAGE):
            return _err(403, "nedostatečná oprávnění")
        data = await _json(request)
        order = data.get("order") if isinstance(data, dict) else None
        canary = data.get("canary", upgrades.CANARY_DEFAULT) if isinstance(data, dict) else upgrades.CANARY_DEFAULT
        backup = data.get("backup", True) if isinstance(data, dict) else True
        if not isinstance(backup, bool):
            raise ServiceError("backup: ano nebo ne")
        res = await run_in_threadpool(upgrades.start, st.db, tid, sid, p.user_id, client_ip(request), order, canary, backup)
        return json_response(res, 201)

    def q():
        with tenant_scope(st.db, tid) as tx:
            cands = upgrades.candidates(tx, sid)
            return {"candidates": [{"device_id": str(c["id"]), "label": c["identity"] or c["serial"],
                                    "role": c["role"], "from": (c["ros_version"] or "").split(" ")[0],
                                    "version": c["latest"], "depth": c.get("depth"), "kind": c["kind"], "channel": c.get("channel") or "",
                                    "fw": f"{c['fw_from']} → {c['fw_to']}" if c["kind"] == "firmware" else None,
                                    "fw_blocked": bool(c.get("fw_blocked"))}
                                   for c in cands],
                    "jobs": upgrades.jobs(tx, sid), "auto": _auto_view(autoupdate.get(tx, sid))}

    return json_response(await run_in_threadpool(q))


def _auto_view(pol: dict) -> dict:
    return {k: pol.get(k) for k in ("enabled", "days", "from", "to", "delay_days", "canary", "scheduled", "last")}


@endpoint(MANAGE)
async def site_autoupdate(request: Request, p: Principal, tid: str) -> Response:
    """Automatic and scheduled site updates (PUT the whole setting including `scheduled`)."""
    from .. import autoupdate

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    pol = await run_in_threadpool(autoupdate.set_policy, st.db, tid, sid, data, p.user_id, client_ip(request))
    return json_response(_auto_view(pol))


@endpoint(MANAGE)
async def upgrade_cancel(request: Request, p: Principal, tid: str) -> Response:
    from .. import upgrades

    st = get_state(request)
    jid = _int(request.path_params["job_id"], 0, 0, 2**62)
    await run_in_threadpool(upgrades.cancel, st.db, tid, jid, p.user_id, client_ip(request))
    return json_response({"ok": True})


@endpoint(READ)
async def alert_list(request: Request, p: Principal, tid: str) -> Response:
    from .. import alertmute
    st = get_state(request)
    open_only = request.query_params.get("all") != "1"

    def q():
        with tenant_scope(st.db, tid) as tx:
            return tx.fetchall(
                f"""SELECT a.id, a.device_id, d.identity, d.serial, s.name AS site, a.kind, a.subject,
                           a.severity::text AS severity, a.message, a.opened_at, a.last_seen_at, a.resolved_at,
                           a.acknowledged_at, u.email AS acknowledged_by, a.incident_id, a.incident_role,
                           {alertmute.MUTED_UNTIL} AS muted_until, {alertmute.MUTE_ID} AS mute_id
                    FROM alert a JOIN device d ON d.id = a.device_id LEFT JOIN site s ON s.id = d.site_id
                    LEFT JOIN app_user u ON u.id = a.acknowledged_by
                    {"WHERE a.resolved_at IS NULL" if open_only else ""}
                    ORDER BY a.resolved_at IS NULL DESC,
                             CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, a.opened_at DESC
                    LIMIT 300""")

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def incident_list(request: Request, p: Principal, tid: str) -> Response:
    """Incidents: outages merged by topology (cause + consequences). ?all=1 also closed ones within 7 days."""
    from .. import incidents
    st = get_state(request)
    all_ = request.query_params.get("all") == "1"

    def q():
        with tenant_scope(st.db, tid) as tx:
            return incidents.listing(tx, all_)

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def incident_ack(request: Request, p: Principal, tid: str) -> Response:
    from .. import incidents
    from ..services import audit
    st = get_state(request)
    iid = _int(request.path_params["incident_id"], 0, 0, 2**62)

    def q():
        with tenant_scope(st.db, tid) as tx:
            r = incidents.acknowledge(tx, iid, p.user_id)
            audit(tx, "incident.ack", tenant_id=tid, user_id=p.user_id, target=f"incident:{iid}",
                  after={"title": r["title"]}, ip=client_ip(request))
        return {"ok": True}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def alert_ack(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    aid = _int(request.path_params["alert_id"], 0, 0, 2**62)

    def q():
        with tenant_scope(st.db, tid) as tx:
            n = tx.execute("""UPDATE alert SET acknowledged_by = %(u)s, acknowledged_at = now()
                              WHERE id = %(i)s AND acknowledged_at IS NULL""", {"u": p.user_id, "i": aid})
            if not n:
                raise NotFound("alert neexistuje nebo je už potvrzený")
            audit(tx, "alert.ack", tenant_id=tid, user_id=p.user_id, target=f"alert:{aid}", ip=client_ip(request))

    await run_in_threadpool(q)
    return json_response({"ok": True})


@endpoint(OPERATE)
async def alert_mute(request: Request, p: Principal, tid: str) -> Response:
    """Mute for a time: {scope: alert|device|kind, hours: 1|8|24|168|720}."""
    from .. import alertmute
    st = get_state(request)
    aid = _int(request.path_params["alert_id"], 0, 0, 2**62)
    body = await _json(request)
    try:
        hours = int(body.get("hours") or 0)
    except (TypeError, ValueError):
        hours = 0

    def q():
        with tenant_scope(st.db, tid) as tx:
            return alertmute.create(tx, tid, aid, str(body.get("scope") or "alert"), hours, user_id=p.user_id, ip=client_ip(request))

    return json_response({"ok": True, **(await run_in_threadpool(q))})


@endpoint(OPERATE)
async def alert_unmute(request: Request, p: Principal, tid: str) -> Response:
    from .. import alertmute
    st = get_state(request)
    mid = _int(request.path_params["mute_id"], 0, 0, 2**62)

    def q():
        with tenant_scope(st.db, tid) as tx:
            alertmute.delete(tx, tid, mid, user_id=p.user_id, ip=client_ip(request))

    await run_in_threadpool(q)
    return json_response({"ok": True})


# --- managed mode (F5a): site intent, takeover, reconcile ------------------------------------------

@endpoint(READ)
async def site_intent_get(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    return json_response(await run_in_threadpool(takeover.site_intent_view, st.db, tid, sid))


@endpoint(MANAGE)
async def site_intent_put(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    before = await _drift(st, tid, sid)
    new = await run_in_threadpool(takeover.set_site_intent, st.db, tid, sid, data, p.user_id, client_ip(request))
    return json_response({"ok": True, "intent": new, "apply": await _autoapply(st, p, tid, sid, request, drift=before)})


async def _drift(st, tid: str, sid: str, **kw) -> dict:
    """Differences of managed devices from the intent BEFORE saving – such devices do not get the plan approved
    automatically (autoapply.site drift=…)."""
    from .. import autoapply

    return await run_in_threadpool(lambda: autoapply.drift(st.db, st.settings, tid, sid, **kw))


async def _drift_dev(st, tid: str, did: str) -> dict:
    from .. import autoapply

    return await run_in_threadpool(autoapply._device_drift, st.db, st.settings, tid, did)


async def _autoapply(st, p: Principal, tid: str, sid: str, request: Request, **kw) -> dict:
    """After saving the intent (networks, Wi-Fi, AP groups, exceptions) deploy it right away to the managed devices."""
    from .. import autoapply

    return await run_in_threadpool(lambda: autoapply.site(st.db, st.settings, st.box, tid, sid, p.user_id,
                                                          client_ip(request), can_approve=p.can(tid, MANAGE), **kw))


@endpoint(MANAGE)
async def site_intent_reconcile(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    out = await run_in_threadpool(takeover.generate_switch_plans, st.db, st.settings, tid, sid, p.user_id,
                                  client_ip(request))
    from ..services import kick

    for o in out:
        if o.get("result") == "auto":
            kick(st.db, st.settings, st.box, tid, o["device_id"])
    return json_response({"devices": out})


@endpoint(READ)
async def site_vpn(request: Request, p: Principal, tid: str) -> Response:
    """VPN for clients (vpn.py): WireGuard servers on the managed gateway, clients and their state from the gateway."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return vpn.view(tx, sid)

    out = await run_in_threadpool(q)
    out["mail_targets"] = await run_in_threadpool(vpn.mail_targets, st.db, st.settings, st.box)
    return json_response(out)


@endpoint(MANAGE)
async def site_vpn_server(request: Request, p: Principal, tid: str) -> Response:
    """A new (POST), edited (PUT) or removed (DELETE) server; then the gateway reconcile (a plan with a safeguard)."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    srv = request.path_params.get("server_id")
    srv = _uuid(srv) if srv else None
    ip = client_ip(request)
    before = await _drift(st, tid, sid, gateway_only=True)
    if request.method == "DELETE":
        res = await run_in_threadpool(vpn.delete_server, st.db, tid, sid, srv, p.user_id, ip)
    else:
        data = await _json(request)
        res = await run_in_threadpool(vpn.save_server, st.db, tid, sid, data, srv, p.user_id, ip)
    apply = await _autoapply(st, p, tid, sid, request, only={res["device_id"]}, wifi=False, drift=before)
    return json_response({**res, "apply": apply}, 201 if request.method == "POST" else 200)


@endpoint(READ)
async def site_s2s(request: Request, p: Principal, tid: str) -> Response:
    """WireGuard between sites (s2s.py): the site's links with the state of both sides, sites for a new link."""
    from .. import s2s

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return s2s.view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_s2s_link(request: Request, p: Principal, tid: str) -> Response:
    """A new (POST), edited (PUT) or removed (DELETE) link; then the reconcile of both gateways (plans with a safeguard)."""
    from .. import s2s

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    lid = request.path_params.get("link_id")
    lid = _uuid(lid) if lid else None
    ip = client_ip(request)
    data = await _json(request) if request.method != "DELETE" else {}

    def sites_of() -> set[str]:
        out = {sid}
        if lid:
            with tenant_scope(st.db, tid) as tx:
                r = tx.fetchone("SELECT site_a, site_b FROM s2s_link WHERE id = %(i)s", {"i": lid})
            out |= {str(r["site_a"]), str(r["site_b"])} if r else set()
        elif isinstance(data, dict) and data.get("site_b"):
            try:
                out.add(_uuid(data["site_b"]))
            except NotFound:
                pass
        return out

    before: dict = {}
    for site in await run_in_threadpool(sites_of):
        before.update(await _drift(st, tid, site, gateway_only=True))
    if request.method == "DELETE":
        res = await run_in_threadpool(s2s.delete, st.db, tid, sid, lid, p.user_id, ip)
    else:
        res = await run_in_threadpool(s2s.save, st.db, tid, sid, data, lid, p.user_id, ip)
    apply = {}
    for site, dev in zip(res["sites"], res["devices"]):
        apply[site] = await _autoapply(st, p, tid, site, request, only={dev}, wifi=False, drift=before)
    return json_response({**res, "apply": apply}, 201 if request.method == "POST" else 200)


@endpoint(READ)
async def site_ipsec(request: Request, p: Principal, tid: str) -> Response:
    """IPsec tunnels to third-party peers (ipsec.py): tunnels with state, our CA, presets and allowed choices."""
    from .. import ipsec

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return ipsec.view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_ipsec_tunnel(request: Request, p: Principal, tid: str) -> Response:
    """A new (POST), edited (PUT) or removed (DELETE) tunnel; then the gateway reconcile (plan with a safeguard).
    The PSK comes back only when it was just generated or changed – it is shown once."""
    from .. import ipsec

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    t = request.path_params.get("tunnel_id")
    t = _uuid(t) if t else None
    ip = client_ip(request)
    before = await _drift(st, tid, sid, gateway_only=True)
    if request.method == "DELETE":
        res = await run_in_threadpool(ipsec.delete, st.db, tid, sid, t, p.user_id, ip)
    else:
        data = await _json(request)
        res = await run_in_threadpool(ipsec.save, st.db, st.settings, st.box, tid, sid, data, t, p.user_id, ip)
    apply = (await _autoapply(st, p, tid, sid, request, only={res["device_id"]}, wifi=False, drift=before)
             if res.get("device_id") else {})
    return json_response({**res, "apply": apply}, 201 if request.method == "POST" else 200)


@endpoint(MANAGE)
async def site_ipsec_renew(request: Request, p: Principal, tid: str) -> Response:
    """A new certificate of the tunnel (created on the gateway at the reconcile)."""
    from .. import ipsec

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    t = _uuid(request.path_params["tunnel_id"])
    before = await _drift(st, tid, sid, gateway_only=True)
    res = await run_in_threadpool(ipsec.renew_cert, st.db, tid, sid, t, p.user_id, client_ip(request))
    apply = (await _autoapply(st, p, tid, sid, request, only={res["device_id"]}, wifi=False, drift=before)
             if res.get("device_id") else {})
    return json_response({**res, "apply": apply})


@endpoint(READ)
async def site_ipsec_ca(request: Request, p: Principal, tid: str) -> Response:
    """Our CA (public certificate) for the peer – exported from the gateway on demand."""
    from .. import ipsec

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    pem = await run_in_threadpool(ipsec.export_ca, st.db, st.box, tid, sid)
    return Response(pem, media_type="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="mtc-ipsec-ca.crt"', "Cache-Control": "no-store"})


@endpoint(MANAGE)
async def site_vpn_client(request: Request, p: Principal, tid: str) -> Response:
    """A new client {server_id, person, device, public_key, psk, expires} – the keys were created in the browser.
    Returns the address and networks for the configuration; the plan for the gateway is approved right away (admin)."""
    from .. import vpn
    from ..services import kick_for_command

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    srv = _uuid(str(data.get("server_id") or ""))
    res = await run_in_threadpool(vpn.add_client, st.db, st.box, tid, sid, srv, data, p.user_id, client_ip(request))
    try:
        cid = await run_in_threadpool(plans.approve_plan, st.db, st.settings, tid, res["plan_id"], p.user_id, client_ip(request))
        await run_in_threadpool(kick_for_command, st.db, st.settings, st.box, tid, cid)
        res["command_id"] = cid
    except ServiceError as e:
        res["approve_error"] = str(e)
    return json_response(res, 201)


async def _vpn_send(st, p: Principal, tid: str, request: Request, res: dict) -> dict:
    """Approve and send the VPN plan right away (admin); otherwise it waits in Changes."""
    from ..services import kick_for_command

    try:
        cid = await run_in_threadpool(plans.approve_plan, st.db, st.settings, tid, res["plan_id"], p.user_id, client_ip(request))
        await run_in_threadpool(kick_for_command, st.db, st.settings, st.box, tid, cid)
        res["command_id"] = cid
    except ServiceError as e:
        res["approve_error"] = str(e)
    return res


@endpoint(MANAGE)
async def site_vpn_client_edit(request: Request, p: Principal, tid: str) -> Response:
    """Client edit: {expires, limit_mbps, hours}; {enabled: bool} = enable / disable the key; {flag: null} = suspicion
    checked."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    cid = _uuid(request.path_params["client_id"])
    data = await _json(request)
    ip = client_ip(request)
    if "flag" in data:
        await run_in_threadpool(vpn.clear_flag, st.db, tid, sid, cid, p.user_id, ip)
        return json_response({"ok": True})
    if "enabled" in data:
        res = await run_in_threadpool(vpn.set_enabled, st.db, tid, sid, cid, bool(data["enabled"]), p.user_id, ip)
    else:
        res = await run_in_threadpool(vpn.update_client, st.db, tid, sid, cid, data, p.user_id, ip)
        if "plan_id" not in res:
            return json_response(res)
    return json_response(await _vpn_send(st, p, tid, request, res))


@endpoint(MANAGE)
async def site_vpn_invite(request: Request, p: Principal, tid: str) -> Response:
    """One-time invitation {server_id, person, device, expires, limit_mbps, hours} or {replaces} = a new configuration
    instead of the old one. The link and the verification code are only in this response."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "DELETE":
        await run_in_threadpool(vpn.cancel_invite, st.db, tid, sid, _uuid(request.path_params["invite_id"]), p.user_id,
                                client_ip(request))
        return json_response({"ok": True})
    data = await _json(request)
    if data.get("replaces") and not data.get("server_id"):
        def srv():
            with tenant_scope(st.db, tid) as tx:
                r = tx.fetchone("SELECT server_id FROM vpn_client WHERE id = %(i)s", {"i": _uuid(str(data["replaces"]))})
                return str(r["server_id"]) if r else None
        data["server_id"] = await run_in_threadpool(srv)
    data["server_id"] = _uuid(str(data.get("server_id") or ""))
    res = await run_in_threadpool(vpn.create_invite, st.db, st.settings, tid, sid, data, p.user_id, client_ip(request), st.box)
    return json_response(res, 201)


@endpoint(MANAGE)
async def site_vpn_invite_code(request: Request, p: Principal, tid: str) -> Response:
    """Verification code of automatic key rotation (the code is not sent by e-mail – the admin tells it). The display goes into the audit."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    code = await run_in_threadpool(vpn.invite_code, st.db, st.box, tid, sid, _uuid(request.path_params["invite_id"]),
                                   p.user_id, client_ip(request))
    return json_response({"code": code})


@endpoint(MANAGE)
async def site_vpn_port_test(request: Request, p: Principal, tid: str) -> Response:
    """Port test from outside: 3 UDP packets to each address, the result by the rule counter on the gateway (only on the button)."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    res = await run_in_threadpool(vpn.port_test, st.db, st.box, tid, sid, _uuid(request.path_params["server_id"]),
                                  p.user_id, client_ip(request))
    return json_response(res)


@endpoint(READ)
async def site_ptmp(request: Request, p: Principal, tid: str) -> Response:
    """Point-to-multipoint (ptmp.py): transmitters with clients, site radios for selection, chosen modes."""
    from .. import ptmp

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return ptmp.site_view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_ptmp_role(request: Request, p: Principal, tid: str) -> Response:
    """Radio mode {ref, role, ap_ref?, lost_min?} – only a record in the controller, nothing changes on the device."""
    from .. import ptmp

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    return json_response(await run_in_threadpool(ptmp.set_role, st.db, tid, sid, data, p.user_id, client_ip(request)))


@endpoint(MANAGE)
async def site_ptmp_station(request: Request, p: Principal, tid: str) -> Response:
    """POST {ap_ref, sta_ref | mac + name} = assign a client to a transmitter; DELETE ?ap_ref=&mac= = it no longer belongs to it."""
    from .. import ptmp

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    ip = client_ip(request)
    if request.method == "DELETE":
        qp = request.query_params
        await run_in_threadpool(ptmp.remove_station, st.db, tid, sid, qp.get("ap_ref"), qp.get("mac"), p.user_id, ip)
        return json_response({"ok": True})
    data = await _json(request)
    return json_response(await run_in_threadpool(ptmp.add_station, st.db, tid, sid, data, p.user_id, ip), 201)


@endpoint(READ)
async def site_dns(request: Request, p: Principal, tid: str) -> Response:
    """Static DNS records on the gateway (dnsrec.py), manual records from the gateway and the DNS check in the networks."""
    from .. import dnsrec

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return dnsrec.view(tx, sid)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_dns_save(request: Request, p: Principal, tid: str) -> Response:
    """PUT {records} = store the records and reconcile the gateway (a plan with a safeguard); PATCH {alert} / {ack, value} / {unack}."""
    from .. import dnsrec

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    ip = client_ip(request)
    if request.method == "PATCH":
        return json_response(await run_in_threadpool(dnsrec.set_options, st.db, tid, sid, data, p.user_id, ip))
    before = await _drift(st, tid, sid, gateway_only=True)
    res = await run_in_threadpool(dnsrec.save_records, st.db, tid, sid, data.get("records"), p.user_id, ip)
    apply = await _autoapply(st, p, tid, sid, request, only={res["device_id"]}, wifi=False, drift=before)
    return json_response({**res, "apply": apply})


@endpoint(READ)
async def site_vpn_history(request: Request, p: Principal, tid: str) -> Response:
    """Traffic → VPN: connections in the period ?from=&to=&server=&client= (dates YYYY-MM-DD)."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    qp = request.query_params
    srv = _uuid(qp["server"]) if qp.get("server") else None
    cl = _uuid(qp["client"]) if qp.get("client") else None

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return vpn.history(tx, sid, qp.get("from"), qp.get("to"), srv, cl, limit=1000)

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_vpn_export(request: Request, p: Principal, tid: str) -> Response:
    """Export for CSV {kind: sessions|audit|both, from, to, server_id, client_id} – recorded in the audit."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    for k in ("server_id", "client_id"):
        data[k] = _uuid(str(data[k])) if data.get(k) else None
    return json_response(await run_in_threadpool(vpn.export, st.db, tid, sid, data, p.user_id, client_ip(request)))


@endpoint(MANAGE)
async def site_vpn_cloud_off(request: Request, p: Principal, tid: str) -> Response:
    """Disable IP Cloud (DDNS) on the gateway – a plan with a safeguard, approve and send right away."""
    from .. import vpn

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    res = await run_in_threadpool(vpn.cloud_off, st.db, tid, sid, p.user_id, client_ip(request))
    return json_response(await _vpn_send(st, p, tid, request, res))


@endpoint(MANAGE)
async def site_vpn_revoke(request: Request, p: Principal, tid: str) -> Response:
    """Removing clients {ids} (one client or all of a person's devices) with one plan with a safeguard."""
    from .. import vpn
    from ..services import kick_for_command

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    ids = [_uuid(str(x)) for x in data.get("ids") or []] if isinstance(data.get("ids"), list) else None
    res = await run_in_threadpool(vpn.revoke, st.db, tid, sid, ids, p.user_id, client_ip(request))
    try:
        cid = await run_in_threadpool(plans.approve_plan, st.db, st.settings, tid, res["plan_id"], p.user_id, client_ip(request))
        await run_in_threadpool(kick_for_command, st.db, st.settings, st.box, tid, cid)
        res["command_id"] = cid
    except ServiceError as e:
        res["approve_error"] = str(e)
    return json_response(res)


@endpoint(READ)
async def site_zone_policy_get(request: Request, p: Principal, tid: str) -> Response:
    """Zone matrix of the managed gateway for editing (Firewall → Rules between zones)."""
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    return json_response(await run_in_threadpool(takeover.zone_policy_view, st.db, tid, sid))


@endpoint(MANAGE)
async def site_zone_policy_put(request: Request, p: Principal, tid: str) -> Response:
    """Matrix cell edit: {src, dst, cell: {action, exceptions} | null, preview}. Without preview it stores and deploys to
    the gateway with a plan with automatic revert (when the gateway does not respond after the change, it reverts by itself)."""
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    cell = data.get("cell")
    if cell is not None and not isinstance(cell, dict):
        raise ServiceError("cell je objekt nebo null")
    preview = bool(data.get("preview"))
    before = {} if preview else await _drift(st, tid, sid, gateway_only=True)
    res = await run_in_threadpool(lambda: takeover.set_zone_cell(
        st.db, st.settings, tid, sid, str(data.get("src") or ""), str(data.get("dst") or ""), cell,
        preview=preview, user_id=p.user_id, ip=client_ip(request)))
    if preview:
        return json_response(res)
    apply = await _autoapply(st, p, tid, sid, request, only={res["device_id"]}, wifi=False, drift=before)
    return json_response({"ok": True, "cell": res["cell"], "apply": apply})


@endpoint(READ)
async def device_gateway_get(request: Request, p: Principal, tid: str) -> Response:
    """Managed gateway settings (WAN, DHCP per network, proposed zones)."""
    from .. import takeover

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    return json_response(await run_in_threadpool(takeover.gateway_view, st.db, st.box, tid, did))


@endpoint(MANAGE)
async def device_gateway_put(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    before = await _drift_dev(st, tid, did)
    new = await run_in_threadpool(takeover.set_gateway, st.db, st.box, tid, did, data, p.user_id, client_ip(request))

    def site_of():
        with tenant_scope(st.db, tid) as tx:
            r = tx.fetchone("SELECT site_id, managed_at FROM device WHERE id = %(d)s", {"d": did})
        return r if r and r["site_id"] and r["managed_at"] else None

    r = await run_in_threadpool(site_of)
    apply = await _autoapply(st, p, tid, str(r["site_id"]), request, only={did}, drift=before) if r else None
    return json_response({"ok": True, "gateway": new, "apply": apply})


@endpoint(READ)
async def device_takeover_get(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    from .. import netsvc

    ctl = await run_in_threadpool(netsvc.device_view, st.db, st.settings)
    return json_response(await run_in_threadpool(takeover.preview, st.db, tid, did, ctl))


@endpoint(MANAGE)
async def device_takeover_post(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    out = await run_in_threadpool(takeover.create_takeover_plan, st.db, st.settings, st.box, tid, did,
                                  data.get("confirm_custom") is True, p.user_id, client_ip(request),
                                  data.get("confirm_ports") is True)
    return json_response(out, 201)


@endpoint(MANAGE)
async def device_internet_put(request: Request, p: Principal, tid: str) -> Response:
    """Exception from the isolation of a managed device: {"allow": true} = the device may go to the internet (audit)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    allow = data.get("allow") is True
    before = await _drift_dev(st, tid, did)

    def run():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone("SELECT site_id, managed_at FROM device WHERE id = %(d)s AND state <> 'removed'", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            old = tx.fetchone("SELECT internet FROM device_intent WHERE device_id = %(d)s", {"d": did})
            tx.execute("""INSERT INTO device_intent (tenant_id, device_id, internet, updated_by) VALUES (%(t)s, %(d)s, %(a)s, %(u)s)
                          ON CONFLICT (device_id) DO UPDATE SET internet = EXCLUDED.internet, updated_by = EXCLUDED.updated_by,
                              updated_at = now()""", {"t": tid, "d": did, "a": allow, "u": str(p.user_id) if p.user_id else None})
            audit(tx, "device.internet", tenant_id=tid, user_id=p.user_id, target=f"device:{did}",
                  before={"allow": bool(old and old["internet"])}, after={"allow": allow}, ip=client_ip(request))
            return d

    d = await run_in_threadpool(run)
    apply = (await _autoapply(st, p, tid, str(d["site_id"]), request, only={did}, wifi=False, drift=before)
             if d["site_id"] and d["managed_at"] else None)
    return json_response({"ok": True, "allow": allow, "apply": apply})


@endpoint(READ)
async def mng_port_get(request: Request, p: Principal, tid: str) -> Response:
    """The emergency access dialog: the chosen port and which ports can be chosen."""
    from .. import mngport

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    return json_response(await run_in_threadpool(mngport.view, st.db, tid, did))


@endpoint(OPERATE)
async def mng_port_put(request: Request, p: Principal, tid: str) -> Response:
    """Chooses or removes the emergency access port; on a managed device the change is deployed right away
    (the reconcile of this device, with the automatic revert)."""
    from .. import mngport

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    before = await _drift_dev(st, tid, did)
    res = await run_in_threadpool(mngport.set_port, st.db, tid, did, data.get("port"), p.user_id, client_ip(request))
    apply = (await _autoapply(st, p, tid, str(res["site_id"]), request, only={did}, wifi=False, drift=before)
             if res["changed"] and res["managed"] and res["site_id"] else None)
    return json_response({"ok": True, "mng_port": res["mng_port"], "changed": res["changed"], "apply": apply})


@endpoint(READ)
async def device_sheet(request: Request, p: Principal, tid: str) -> Response:
    """The printable settings sheet of a device (the state from the last inventory, no secrets)."""
    from .. import mngport

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    return json_response(await run_in_threadpool(mngport.sheet, st.db, tid, did))


@endpoint(OPERATE)
async def device_intent_put(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    before = await _drift_dev(st, tid, did)
    new = await run_in_threadpool(takeover.set_device_intent, st.db, tid, did, data, p.user_id, client_ip(request))

    def site_of():
        with tenant_scope(st.db, tid) as tx:
            r = tx.fetchone("SELECT site_id, managed_at FROM device WHERE id = %(d)s", {"d": did})
        return r if r and r["site_id"] and r["managed_at"] else None

    r = await run_in_threadpool(site_of)
    apply = await _autoapply(st, p, tid, str(r["site_id"]), request, only={did}, drift=before) if r else None
    return json_response({"ok": True, "device_intent": new, "apply": apply})


@endpoint(READ)
async def device_ports_as_is(request: Request, p: Principal, tid: str) -> Response:
    """GET: ports the reconcile would change only because nothing announces itself on them (a server with VLANs);
    POST {"ports": [...]}: take them as they are into the device exceptions. Nothing goes to the device – the intent
    only starts to match it."""
    from .. import takeover

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    if request.method == "GET":
        return json_response(await run_in_threadpool(takeover.ports_as_is, st.db, tid, did))
    if not p.can(tid, OPERATE):
        return _err(404, "nenalezeno")
    data = await _json(request)
    out = await run_in_threadpool(takeover.adopt_ports_as_is, st.db, tid, did, (data or {}).get("ports"), p.user_id,
                                  client_ip(request), (data or {}).get("bonds"))
    return json_response(out)


@endpoint(MANAGE)
async def site_ssid_create(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    out = await run_in_threadpool(takeover.save_ssid, st.db, st.box, tid, sid, data, None, p.user_id, client_ip(request))
    out["apply"] = await _autoapply(st, p, tid, sid, request, switches=False)
    return json_response(out, 201)


@endpoint(MANAGE)
async def site_ssid_update(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    ssid_id = _uuid(request.path_params["ssid_id"])
    data = await _json(request)
    out = await run_in_threadpool(takeover.save_ssid, st.db, st.box, tid, sid, data, ssid_id, p.user_id,
                                  client_ip(request))
    out["apply"] = await _autoapply(st, p, tid, sid, request, switches=False)
    return json_response(out)


@endpoint(MANAGE)
async def site_ssid_delete(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    await run_in_threadpool(takeover.delete_ssid, st.db, tid, sid,
                            _uuid(request.path_params["ssid_id"]), p.user_id, client_ip(request))
    return json_response({"ok": True, "apply": await _autoapply(st, p, tid, sid, request, switches=False)})


@endpoint(READ)
async def site_wifi_preview(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            w = takeover.wifi_preview(tx, sid)
            w["tables"] = [{k: t[k] for k in ("device_id", "device", "table", "sha", "installed")}
                           for t in takeover.wifi_tables(tx, sid)]
        w.pop("host_inv", None)
        return w

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def site_maintenance(request: Request, p: Principal, tid: str) -> Response:
    """Site maintenance windows: GET state, POST new ({minutes} or {from, to}), DELETE end / cancel."""
    from .. import maintenance

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    ip = client_ip(request)
    if request.method == "GET":
        def q():
            with tenant_scope(st.db, tid) as tx:
                return maintenance.status(tx, sid)
        return json_response(await run_in_threadpool(q))
    if request.method == "DELETE":
        wid = str(request.path_params.get("window_id") or "")
        return json_response(await run_in_threadpool(maintenance.end, st.db, tid, sid, wid, p.user_id, ip))
    data = await _json(request)
    return json_response(await run_in_threadpool(maintenance.add, st.db, tid, sid, data, p.user_id, ip), 201)


@endpoint(OPERATE)
async def site_wifi_optimize(request: Request, p: Principal, tid: str) -> Response:
    """Channel and power optimization by measuring the surroundings: preview (GET), deploy / cancel (POST)."""
    from .. import rfopt

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    if request.method == "GET":
        lower = request.query_params.get("lower_tx", "1") != "0"
        return json_response(await run_in_threadpool(rfopt.preview, st.db, tid, sid, lower))
    data = await _json(request)
    ip = client_ip(request)
    if data.get("action") == "reset":
        done = await run_in_threadpool(rfopt.reset, st.db, tid, sid, p.user_id, ip)
        out: dict = {"reset": done}
    else:
        out = await run_in_threadpool(rfopt.apply, st.db, tid, sid, bool(data.get("lower_tx", True)), p.user_id, ip)
    out["apply"] = await _autoapply(st, p, tid, sid, request, switches=False)
    return json_response(out, 201)


@endpoint(MANAGE)
async def site_wifi_plan(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    out = await run_in_threadpool(takeover.create_wifi_plan, st.db, st.box, tid, sid, p.user_id, client_ip(request))
    return json_response(out, 201)


@endpoint(READ)
async def site_ssids(request: Request, p: Principal, tid: str) -> Response:
    """Site SSIDs including names and VLANs of multiple passwords (not the passwords)."""
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            return takeover.list_ssids(tx, sid)

    return json_response({"ssids": await run_in_threadpool(q)})


@endpoint(MANAGE)
async def site_ssid_ppsk_reveal(request: Request, p: Principal, tid: str) -> Response:
    from .. import takeover

    st = get_state(request)
    out = await run_in_threadpool(takeover.reveal_ppsk, st.db, st.box, tid, _uuid(request.path_params["site_id"]),
                                  _uuid(request.path_params["ssid_id"]), p.user_id, client_ip(request))
    return json_response({"ppsk": out})


@endpoint(OPERATE)
async def site_ap_group(request: Request, p: Principal, tid: str) -> Response:
    """Moving APs into a group: {"devices": [...], "group": "g-…" | null}."""
    from .. import takeover

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    group = data.get("group")
    if group is not None and not isinstance(group, str):
        raise ServiceError("neplatná skupina")
    devs = data.get("devices")
    if not isinstance(devs, list):
        raise ServiceError("vyber zařízení")
    out = await run_in_threadpool(takeover.set_ap_group, st.db, tid, sid, [_uuid(str(d)) for d in devs], group,
                                  p.user_id, client_ip(request))
    out["apply"] = await _autoapply(st, p, tid, sid, request, switches=False)
    return json_response(out)


@endpoint(READ)
async def tenant_security(request: Request, p: Principal, tid: str) -> Response:
    """Security findings of all tenant devices (for click-through from the overview) with the option to fix them."""
    from .. import hardening

    st = get_state(request)

    def q():
        with tenant_scope(st.db, tid) as tx:
            rows = tx.fetchall(
                """SELECT d.id, d.serial, d.identity, d.state, s.name AS site, i.data AS findings,
                          d.managed_at IS NOT NULL AS managed
                   FROM device d JOIN device_inventory i ON i.device_id = d.id AND i.section = 'hardening'
                   LEFT JOIN site s ON s.id = d.site_id
                   WHERE d.state <> 'removed' ORDER BY s.name, d.identity, d.serial""")
            plans_open = {str(r["device_id"]) for r in tx.fetchall(
                """SELECT device_id FROM config_plan WHERE module = 'hardening'
                   AND status IN ('draft', 'queued', 'confirming')""")}
        out = []
        for r in rows:
            f = [x for x in (r["findings"] if isinstance(r["findings"], list) else []) if isinstance(x, dict)]
            if f:
                out.append({"id": str(r["id"]), "serial": r["serial"], "identity": r["identity"], "state": r["state"],
                            "site": r["site"], "findings": hardening.fixable(f), "plan_open": str(r["id"]) in plans_open,
                            "managed": bool(r["managed"])})
        return out

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def device_hardening_fix(request: Request, p: Principal, tid: str) -> Response:
    """Plan to fix selected security findings (with automatic revert)."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    if data.get("preview"):
        # a monitored device: only the commands to paste into the terminal (the controller does not change it)
        from .. import hardening

        def q():
            codes = data.get("codes")
            if not isinstance(codes, list) or not codes or not all(isinstance(c, str) for c in codes):
                raise ServiceError("vyber nálezy k opravě")
            with tenant_scope(st.db, tid) as tx:
                if not tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s", {"d": did}):
                    raise NotFound("zařízení neexistuje")
                inv = inventory.load(tx, did, ["hardening"])
            try:
                apply, _revert, labels = hardening.fix_scripts(codes, inv.get("hardening") or [])
            except ValueError as e:
                raise ServiceError(str(e)) from e
            return {"script": apply, "labels": labels}

        return json_response(await run_in_threadpool(q))
    out = await run_in_threadpool(plans.create_hardening_plan, st.db, tid, did, data.get("codes"), p.user_id,
                                  client_ip(request))
    return json_response(out, 201)


@endpoint(READ)
async def device_fwcheck(request: Request, p: Principal, tid: str) -> Response:
    """Firewall – overview and check: findings, what is visible from the internet, summary. POST = a "would it pass?" test
    {src, dst, protocol, port}. Only reads from the inventory, sends nothing to the device."""
    from .. import fwcheck

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    body = await _json(request) if request.method == "POST" else None

    def q():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone("SELECT id, managed_at FROM device WHERE id = %(d)s", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            inv = inventory.load(tx, did, fwcheck.SECTIONS)
        if body is not None:
            try:
                return fwcheck.trace(inv, body.get("src"), body.get("dst"), body.get("protocol"), body.get("port"))
            except fwcheck.TraceError as e:
                raise ServiceError(str(e)) from None
        return fwcheck.check(inv, managed=d["managed_at"] is not None) or {"findings": [], "exposed": [], "summary": None, "uptime_days": None}

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def device_manual(request: Request, p: Principal, tid: str) -> Response:
    """Manual changes of the device: open records, the last decisions and the difference against the intent."""
    from .. import manual

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    return json_response(await run_in_threadpool(manual.device_view, st.db, st.settings, tid, did))


@endpoint(MANAGE)
async def device_manual_decide(request: Request, p: Principal, tid: str) -> Response:
    """{"ports": [...], "bonds": [...], "note": "…"}: the listed ports and bonds are accepted into the intent as they
    are, the rest of the difference becomes a reconcile plan (a draft – approved like any other change)."""
    from .. import manual

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request) or {}
    return json_response(await run_in_threadpool(manual.decide, st.db, st.settings, tid, did, data.get("ports"),
                                                 data.get("bonds"), data.get("note"), p.user_id, client_ip(request)))


@endpoint(MANAGE)
async def manual_ack(request: Request, p: Principal, tid: str) -> Response:
    from .. import manual

    st = get_state(request)
    cid = _int(request.path_params["change_id"], 0, 0, 2**62)
    data = await _json(request) or {}
    return json_response(await run_in_threadpool(manual.ack, st.db, st.settings, tid, cid, data.get("note"),
                                                 p.user_id, client_ip(request)))


@endpoint(READ)
async def manual_log(request: Request, p: Principal, tid: str) -> Response:
    """All manual changes of the customer: ?days=&who=&device=&state=open|decided&q="""
    from .. import manual

    st = get_state(request)
    qp = request.query_params
    dev = _uuid(qp.get("device")) if qp.get("device") else ""

    def q():
        with tenant_scope(st.db, tid) as tx:
            return manual.log(tx, _int(qp.get("days"), 30, 0, 400), str(qp.get("who") or "")[:80], dev,
                              str(qp.get("state") or ""), str(qp.get("q") or "")[:100])

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def device_changes(request: Request, p: Principal, tid: str) -> Response:
    """Device configuration change history: controller, outside the controller, automation."""
    from .. import changelog

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    qp = request.query_params

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s", {"d": did}):
                raise NotFound("zařízení neexistuje")
            return changelog.listing(tx, did, _int(qp.get("days"), 30, 0, 400), str(qp.get("src") or ""),
                                     str(qp.get("q") or "")[:100])

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def device_logs(request: Request, p: Principal, tid: str) -> Response:
    """Device logs (syslog) + level and data volume per day."""
    from .. import devlog

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    qp = request.query_params

    def q():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone("SELECT syslog_level, syslog_wifi FROM device WHERE id = %(d)s", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            before = _int(qp.get("before"), 0, 0, 2 ** 62) or None
            logs = devlog.query(tx, did, str(qp.get("q") or "")[:100], _int(qp.get("sev"), 7, 0, 7),
                                _int(qp.get("limit"), 300, 1, 1000), before)
            return {"level": d["syslog_level"], "wifi": d["syslog_wifi"], "logs": logs, "volume": devlog.volume(tx, did),
                    "retention_days": st.settings.syslog.retention_days}

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def device_syslog(request: Request, p: Principal, tid: str) -> Response:
    from .. import devlog
    from ..services import kick

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    level = str(data["level"]) if data.get("level") is not None else None
    wifi = bool(data["wifi"]) if "wifi" in data else None
    out = await run_in_threadpool(devlog.set_level, st.db, st.settings, tid, did, level, p.user_id, client_ip(request), wifi)
    kick(st.db, st.settings, st.box, tid, did)
    return json_response(out)


@endpoint(MANAGE)
async def site_syslog(request: Request, p: Principal, tid: str) -> Response:
    """Log level for all managed devices of the site."""
    from .. import devlog
    from ..services import kick

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    data = await _json(request)
    level = str(data["level"]) if data.get("level") is not None else None
    wifi = bool(data["wifi"]) if "wifi" in data else None
    if level is None and wifi is None:
        raise ServiceError("nic ke změně (level, wifi)")

    def run():
        with tenant_scope(st.db, tid) as tx:
            # Wi-Fi events only where there is Wi-Fi (radios or CAPsMAN) – other devices do not have them
            ids = [str(r["id"]) for r in tx.fetchall(
                """SELECT id FROM device d WHERE site_id = %(s)s AND state IN ('adopted', 'offline')
                     AND (%(only)s::boolean IS NOT TRUE OR EXISTS (SELECT 1 FROM device_inventory i WHERE i.device_id = d.id
                          AND i.section IN ('wifi', 'wireless') AND jsonb_typeof(i.data) = 'array'
                          AND jsonb_array_length(i.data) > 0))""", {"s": sid, "only": level is None})]
        for d in ids:
            devlog.set_level(st.db, st.settings, tid, d, level, p.user_id, client_ip(request), wifi)
        return ids

    ids = await run_in_threadpool(run)
    for d in ids:
        kick(st.db, st.settings, st.box, tid, d)
    return json_response({"level": level, "devices": len(ids)})


@endpoint(READ)
async def site_client_insight(request: Request, p: Principal, tid: str) -> Response:
    """Client connection analysis: network path, signal and traffic over time, AP state, site internet, events."""
    from .. import clientview, leases

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    mac = leases.norm_mac(request.query_params.get("mac"))
    if not mac:
        raise ServiceError("neplatná MAC adresa")
    hours = _int(request.query_params.get("hours"), 24, 1, 168)

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return clientview.insight(tx, sid, mac, hours)

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_wifi_journey(request: Request, p: Principal, tid: str) -> Response:
    """Client Wi-Fi timeline: which AP it was at, signal, roaming, disconnects with a reason, findings."""
    from .. import clientmeta, leases, wifidiag

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    mac = leases.norm_mac(request.query_params.get("mac"))
    if not mac:
        raise ServiceError("neplatná MAC adresa")
    hours = _int(request.query_params.get("hours"), 24, 1, 168)
    import datetime as dt

    until = None
    if request.query_params.get("until"):
        try:
            until = dt.datetime.fromisoformat(request.query_params["until"].replace("Z", "+00:00"))
        except ValueError:
            raise ServiceError("until: neplatný čas") from None
        if until.tzinfo is None:
            until = until.replace(tzinfo=dt.timezone.utc)

    def q():
        with tenant_scope(st.db, tid) as tx:
            j = wifidiag.client_journey(tx, sid, mac, hours, until)
            j["client"] = clientmeta.annotate(tx, [{"mac": mac}])[0]
            c = tx.fetchone("SELECT hostname, ip FROM client WHERE site_id = %(s)s AND mac = %(m)s", {"s": sid, "m": mac})
            j["client"].update(c or {})
        return j

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_wifi_roaming(request: Request, p: Principal, tid: str) -> Response:
    """Site roaming: clients by problem and a matrix of transitions between APs."""
    from .. import clientmeta, wifidiag

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    hours = _int(request.query_params.get("hours"), 24, 1, 168)

    def q():
        with tenant_scope(st.db, tid) as tx:
            r = wifidiag.site_roaming(tx, sid, hours)
            clientmeta.annotate(tx, r["clients"])
            names = {x["mac"]: x for x in tx.fetchall("SELECT mac, hostname FROM client WHERE site_id = %(s)s", {"s": sid})}
            for c in r["clients"]:
                c["hostname"] = (names.get(c["mac"]) or {}).get("hostname")
            r["logging"] = tx.fetchone("""SELECT count(*) FILTER (WHERE syslog_wifi OR syslog_level = 'info') AS on_, count(*) AS n
                                         FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline')""", {"s": sid})
        return r

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def device_bwtests(request: Request, p: Principal, tid: str) -> Response:
    """Device speed tests and possible targets (online tenant devices with their addresses)."""
    from .. import bwtest

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            tests = bwtest.list_tests(tx, did)
            devs = tx.fetchall(
                """SELECT d.id, d.identity, d.serial, d.model, s.name AS site, d.site_id FROM device d
                   LEFT JOIN site s ON s.id = d.site_id WHERE d.state = 'adopted' AND d.id <> %(d)s
                   ORDER BY s.name, d.identity""", {"d": did})
            me = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": did})
            targets = []
            for d in devs:
                addrs = bwtest.target_addresses(inventory.load(tx, d["id"], ["addresses"]))
                if addrs:
                    targets.append({"id": str(d["id"]), "name": d["identity"] or d["serial"], "model": d["model"],
                                    "site": d["site"], "same_site": bool(me) and d["site_id"] == me["site_id"],
                                    "addresses": addrs})
        return {"tests": tests, "targets": targets, "durations": list(bwtest.DURATIONS)}

    return json_response(await run_in_threadpool(q))


@endpoint(OPERATE)
async def device_bwtest_start(request: Request, p: Principal, tid: str) -> Response:
    from .. import bwtest

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    data = await _json(request)
    out = await run_in_threadpool(
        bwtest.start, st.db, st.box, tid, did, _uuid(data.get("to")), str(data.get("address") or ""),
        _int(data.get("duration"), 10, 1, 60), str(data.get("direction") or "both"), str(data.get("protocol") or "tcp"),
        p.user_id, client_ip(request))
    return json_response(out, 201)


@endpoint(READ)
async def device_activity(request: Request, p: Principal, tid: str) -> Response:
    """Pending plans and commands of the device – the UI follows the course of the change by them."""
    st = get_state(request)
    did = _uuid(request.path_params["device_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            d = tx.fetchone("SELECT state, inventory_at, last_checkin_at FROM device WHERE id = %(d)s", {"d": did})
            if not d:
                raise NotFound("zařízení neexistuje")
            pl = tx.fetchall(
                """SELECT id, module, summary, status::text AS status, confirm_deadline FROM config_plan
                   WHERE device_id = %(d)s AND (status IN ('queued', 'confirming')
                         OR finished_at > now() - interval '10 minutes' OR confirmed_at > now() - interval '10 minutes')
                   ORDER BY id DESC LIMIT 10""", {"d": did})
            cmds = tx.fetchall(
                """SELECT id, kind, status::text AS status, created_at, sent_at, finished_at FROM device_command
                   WHERE device_id = %(d)s AND (status IN ('queued', 'sent') OR finished_at > now() - interval '10 minutes')
                   ORDER BY id DESC LIMIT 10""", {"d": did})
        busy = any(x["status"] in ("queued", "confirming") for x in pl) or any(c["status"] in ("queued", "sent") for c in cmds)
        return {**d, "plans": pl, "commands": cmds, "busy": busy}

    return json_response(await run_in_threadpool(q))


# --- default configuration and reporting with the site key ---------------------------------------------------

def _defaults_view(st, key: str) -> dict:
    from .. import defaults, routeros

    opts = routeros.fetch_opts(st.settings)
    base = f"https://{st.settings.web.checkin_host}"
    return {
        "roles": [{"role": r, "label": label, "device_role": defaults.DEVICE_ROLE[r],
                   "one_liner": defaults.one_liner(f"{base}/enroll/{key}/default/{r}", opts)}
                  for r, label in defaults.ROLES.items()],
        "enroll_base": f"{base}/enroll/",
    }


@endpoint(MANAGE)
async def site_defaults(request: Request, p: Principal, tid: str) -> Response:
    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    from ..services import site_enroll_key

    rotate = request.method == "POST"
    key = await run_in_threadpool(site_enroll_key, st.db, st.box, tid, sid, rotate, p.user_id, client_ip(request))
    return json_response(_defaults_view(st, key))


# --- preparing devices before deployment (prep.py) ----------------------------------------------------------

@endpoint(READ)
async def site_prep(request: Request, p: Principal, tid: str) -> Response:
    """What the wizard needs (networks, models, port profiles) and the site's stored designs."""
    from .. import prep

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            return {"context": prep.context(tx, sid), "plans": prep.list_plans(tx, sid)}

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_prep_save(request: Request, p: Principal, tid: str) -> Response:
    from .. import prep

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    pid = request.path_params.get("pid")
    if request.method == "DELETE":
        await run_in_threadpool(prep.delete, st.db, tid, sid, int(pid), p.user_id, client_ip(request))
        return json_response({"ok": True})
    data = await _json(request)
    out = await run_in_threadpool(prep.save, st.db, tid, sid, data, int(pid) if pid is not None else None,
                                  p.user_id, client_ip(request))
    return json_response(out)


def _prep_urls(st, key: str, pid: int):
    from .. import routeros

    base = f"https://{st.settings.web.checkin_host}"
    return f"{base}/enroll/{key}?role=switch", f"{base}/enroll/{key}/prep/{pid}", routeros.fetch_opts(st.settings)


@endpoint(MANAGE)
async def site_prep_review(request: Request, p: Principal, tid: str) -> Response:
    """Design check: port summary, blockers, the script and the one-line command for the device."""
    from .. import defaults, prep
    from ..services import site_enroll_key

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    pid = int(request.path_params["pid"])
    key = await run_in_threadpool(site_enroll_key, st.db, st.box, tid, sid, False, p.user_id, client_ip(request))
    enroll_url, prep_url, opts = _prep_urls(st, key, pid)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return prep.review(tx, sid, pid, enroll_url, opts)

    out = await run_in_threadpool(q)
    out["one_liner"] = defaults.one_liner(prep_url, opts) if out["script"] else None
    return json_response(out)


@endpoint(MANAGE)
async def site_prep_file(request: Request, p: Principal, tid: str) -> Response:
    from .. import prep
    from ..services import site_enroll_key

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    pid = int(request.path_params["pid"])
    key = await run_in_threadpool(site_enroll_key, st.db, st.box, tid, sid, False, p.user_id, client_ip(request))
    enroll_url, _u, opts = _prep_urls(st, key, pid)

    def q():
        with tenant_scope(st.db, tid) as tx:
            return prep.review(tx, sid, pid, enroll_url, opts)

    out = await run_in_threadpool(q)
    if not out["script"]:
        raise ServiceError("; ".join(out["blockers"]))

    def mark():
        with tenant_scope(st.db, tid) as tx:
            prep.mark_fetched(tx, sid, pid)

    await run_in_threadpool(mark)
    return Response(out["script"], media_type="text/plain; charset=us-ascii",
                    headers={"Content-Disposition": f'attachment; filename="mtc-{out["plan"]["name"]}.rsc"'})


@endpoint(READ)
async def site_prep_compare(request: Request, p: Principal, tid: str) -> Response:
    """Design × reality after adoption: what is different on the device than prepared."""
    from .. import prep

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    pid = int(request.path_params["pid"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            pl = prep.get_plan(tx, sid, pid)
            if not pl["device_id"]:
                raise ServiceError("zařízení se s tímhle návrhem ještě nespárovalo")
            d = tx.fetchone("SELECT identity FROM device WHERE id = %(d)s", {"d": pl["device_id"]})
            inv = inventory.load(tx, pl["device_id"], ["bridge_ports", "bridge_vlans", "ethernet", "bonds"])
            return prep.compare(prep.validate(pl["data"]), prep.context(tx, sid), inv, (d or {}).get("identity"))

    return json_response(await run_in_threadpool(q))


@endpoint(MANAGE)
async def site_default_file(request: Request, p: Principal, tid: str) -> Response:
    from .. import defaults, routeros
    from ..services import site_enroll_key

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    role = request.path_params["role"]
    if role not in defaults.ROLES:
        raise NotFound("neznámá role")
    key = await run_in_threadpool(site_enroll_key, st.db, st.box, tid, sid, False, p.user_id, client_ip(request))
    opts = routeros.fetch_opts(st.settings)
    body = defaults.script(role, f"https://{st.settings.web.checkin_host}/enroll/{key}?role={role}", opts)
    return Response(body, media_type="text/plain; charset=us-ascii",
                    headers={"Content-Disposition": f'attachment; filename="mtc-default-{role}.rsc"'})


# --- default passwords from labels -----------------------------------------------------------------------

@endpoint(OPERATE)
async def factory_passwords(request: Request, p: Principal, tid: str) -> Response:
    from .. import factorypw

    st = get_state(request)
    if request.method == "GET":
        return json_response(await run_in_threadpool(factorypw.listing, st.db, tid))
    if not p.can(tid, MANAGE):
        raise NotFound("nenalezeno")
    data = await _json(request)
    out = await run_in_threadpool(factorypw.save, st.db, st.box, tid, str(data.get("serial", "")),
                                  str(data.get("password", "")), data.get("note"), p.user_id, client_ip(request))
    return json_response(out, 201)


@endpoint(MANAGE)
async def factory_passwords_import(request: Request, p: Principal, tid: str) -> Response:
    from .. import factorypw

    st = get_state(request)
    data = await _json(request)
    out = await run_in_threadpool(factorypw.import_csv, st.db, st.box, tid, str(data.get("csv", "")), p.user_id,
                                  client_ip(request))
    return json_response(out)


@endpoint(MANAGE)
async def factory_password_reveal(request: Request, p: Principal, tid: str) -> Response:
    from .. import factorypw

    st = get_state(request)
    pw = await run_in_threadpool(factorypw.reveal, st.db, st.box, tid, request.path_params["serial"], p.user_id,
                                 client_ip(request))
    return json_response({"password": pw})


@endpoint(MANAGE)
async def factory_password_delete(request: Request, p: Principal, tid: str) -> Response:
    from .. import factorypw

    st = get_state(request)
    await run_in_threadpool(factorypw.delete, st.db, tid, request.path_params["serial"], p.user_id, client_ip(request))
    return json_response({"ok": True})


# --- Logs and diagnostics (whole site) ----------------------------------------------------------------


@endpoint(READ)
async def site_logs(request: Request, p: Principal, tid: str) -> Response:
    """Logs of all site devices with filters and counts; `axis=1` = errors and warnings for the timeline (per day)."""
    import datetime as _dt

    from .. import devlog

    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])
    qp = request.query_params
    until = None
    if qp.get("until"):
        try:
            until = _dt.datetime.fromisoformat(str(qp["until"]).replace("Z", "+00:00"))
        except ValueError:
            return _err(400, "neplatný čas")
        if until.tzinfo is None:
            until = until.replace(tzinfo=_dt.timezone.utc)

    def q():
        with tenant_scope(st.db, tid) as tx:
            if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": sid}):
                raise NotFound("lokalita neexistuje")
            if qp.get("axis"):
                return devlog.site_axis(tx, sid, _int(qp.get("hours"), 24, 1, 48), _int(qp.get("back"), 0, 0, 24 * 60))
            out = devlog.site_query(tx, sid, devices=qp.get("dev"), text=str(qp.get("q") or "")[:100], levels=qp.get("lvl"),
                                    groups=qp.get("grp"), until=until, before_id=_int(qp.get("before"), 0, 0, 2 ** 62) or None,
                                    limit=_int(qp.get("limit"), 300, 1, 1000))
            out["devices"] = tx.fetchall(
                """SELECT id::text AS id, coalesce(identity, serial) AS name, syslog_level AS level, state::text AS state
                   FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY 2""", {"s": sid})
            out["retention_days"] = st.settings.syslog.retention_days
            return out

    return json_response(await run_in_threadpool(q))


@endpoint(READ)
async def site_diag(request: Request, p: Principal, tid: str) -> Response:
    """Site diagnostics: VLAN and bridge findings from all managed devices (as in the device detail)."""
    st = get_state(request)
    sid = _uuid(request.path_params["site_id"])

    def q():
        with tenant_scope(st.db, tid) as tx:
            devs = tx.fetchall("""SELECT id, coalesce(identity, serial) AS name FROM device
                                  WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY 2""", {"s": sid})
            out = []
            for d in devs:
                inv = inventory.load(tx, d["id"], ["interfaces", "bridges", "bridge_ports", "bridge_vlans", "vlans"])
                if not inv:
                    continue
                rep = analysis.analyze_vlan(inv).as_dict()
                for f in rep.get("findings") or []:
                    if f.get("code") == "no_data":
                        continue
                    out.append({"device_id": str(d["id"]), "device": d["name"], **f})
            return {"vlan": out}

    return json_response(await run_in_threadpool(q))


# --- WinBox through the controller -------------------------------------------------------------------------


def _connect_host(request: Request) -> str:
    h = (request.headers.get("host") or "").strip()
    return h[: h.rindex(":")] if h.count(":") == 1 or (h.startswith("[") and "]:" in h) else h


@endpoint(OPERATE)
async def device_winbox(request: Request, p: Principal, tid: str) -> Response:
    """GET = state (on, device sessions), POST = open a session (reason → audit)."""
    from .. import winbox

    st = get_state(request)
    did = _uuid(request.path_params["device_id"])
    if request.method == "POST":
        data = await _json(request)
        return json_response(await run_in_threadpool(
            winbox.open_session, st.db, st.box, st.settings, tid, did, user_id=p.user_id, email=p.email,
            manage=p.can(tid, MANAGE), allow_ip=client_ip(request), connect_host=_connect_host(request),
            reason=str(data.get("reason") or "")))
    cfg = await run_in_threadpool(winbox.load_settings, st.db)
    ses = await run_in_threadpool(winbox.list_sessions, st.db, tid, did, 10)
    return json_response({"enabled": cfg["enabled"], "require_reason": cfg["require_reason"],
                          "read_only": not p.can(tid, MANAGE) and cfg["tech_read_only"], **ses,
                          "mine": next((s["id"] for s in ses["live"] if s["user_id"] == str(p.user_id) and s["status"] == "open"), None)})


@endpoint(OPERATE)
async def winbox_session(request: Request, p: Principal, tid: str) -> Response:
    """GET = session (the password only for its author while it runs), POST …/extend = extend, DELETE = end."""
    from .. import winbox

    st = get_state(request)
    sid = _uuid(request.path_params["session_id"])
    if request.method == "DELETE":
        def q():
            r = winbox.get_session(st.db, st.box, tid, sid, p.user_id)
            if r["user_id"] != str(p.user_id) and not p.can(tid, MANAGE):
                raise ServiceError("ukončit může jen ten, kdo relaci otevřel, nebo správce")
            return winbox.close(st.db, st.box, tid, sid, "manual", p.user_id, client_ip(request))
        return json_response({"ok": await run_in_threadpool(q)})
    if request.method == "POST":
        return json_response(await run_in_threadpool(winbox.extend, st.db, tid, sid, p.user_id, p.can(tid, MANAGE),
                                                     client_ip(request)))
    return json_response(await run_in_threadpool(winbox.get_session, st.db, st.box, tid, sid, p.user_id))


def routes() -> list[Route]:
    d = T + "/devices/{device_id}"
    s = T + "/sites/{site_id}"
    return [
        Route(d, device_detail, methods=["GET"]),
        Route(d, device_update, methods=["PATCH"]),
        Route(d + "/activity", device_activity, methods=["GET"]),
        Route(d + "/logs", device_logs, methods=["GET"]),
        Route(d + "/changes", device_changes, methods=["GET"]),
        Route(d + "/fwcheck", device_fwcheck, methods=["GET", "POST"]),
        Route(d + "/syslog", device_syslog, methods=["POST"]),
        Route(d + "/flow", device_flow, methods=["POST"]),
        Route(s + "/syslog", site_syslog, methods=["POST"]),
        Route(s + "/logs", site_logs, methods=["GET"]),
        Route(s + "/diag", site_diag, methods=["GET"]),
        Route(s + "/wifi/journey", site_wifi_journey, methods=["GET"]),
        Route(s + "/client-insight", site_client_insight, methods=["GET"]),
        Route(s + "/wifi/roaming", site_wifi_roaming, methods=["GET"]),
        Route(d + "/bwtest", device_bwtests, methods=["GET"]),
        Route(d + "/bwtest", device_bwtest_start, methods=["POST"]),
        Route(d + "/hardening-fix", device_hardening_fix, methods=["POST"]),
        Route(T + "/security", tenant_security, methods=["GET"]),
        Route(d + "/takeover", device_takeover_get, methods=["GET"]),
        Route(d + "/takeover", device_takeover_post, methods=["POST"]),
        Route(d + "/intent", device_intent_put, methods=["PUT"]),
        Route(d + "/manual", device_manual, methods=["GET"]),
        Route(d + "/manual/decide", device_manual_decide, methods=["POST"]),
        Route(T + "/manual-changes", manual_log, methods=["GET"]),
        Route(T + "/manual-changes/{change_id}/ack", manual_ack, methods=["POST"]),
        Route(d + "/mng-port", mng_port_get, methods=["GET"]),
        Route(d + "/mng-port", mng_port_put, methods=["PUT"]),
        Route(d + "/sheet", device_sheet, methods=["GET"]),
        Route(d + "/ports-as-is", device_ports_as_is, methods=["GET", "POST"]),
        Route(d + "/gateway", device_gateway_get, methods=["GET"]),
        Route(d + "/gateway", device_gateway_put, methods=["PUT"]),
        Route(d + "/internet", device_internet_put, methods=["PUT"]),
        Route(d + "/backup", request_backup, methods=["POST"]),
        Route(T + "/device-backups", device_backups_overview, methods=["GET", "PUT", "POST"]),
        Route(d + "/backups", device_backup_versions, methods=["GET"]),
        Route(d + "/backups/{backup_id}/diff", backup_diff, methods=["GET"]),
        Route(d + "/backups/{backup_id}/download", backup_download, methods=["GET"]),
        Route(d + "/backups/{backup_id}/restore-script", backup_restore_script, methods=["POST"]),
        Route(d + "/vlan-migration", vlan_migration, methods=["GET"]),
        Route(d + "/metrics", metrics, methods=["GET"]),
        Route(d + "/traffic", traffic, methods=["GET"]),
        Route(d + "/port-errors", port_errors, methods=["GET"]),
        Route(d + "/release-notes", release_notes, methods=["GET"]),
        Route(d + "/port-history", port_history, methods=["GET"]),
        Route(d + "/ports/{port}", port_get, methods=["GET"]),
        Route(d + "/ports/{port}/plan", port_plan, methods=["POST"]),
        Route(d + "/dhcp/{server}", dhcp_server_view, methods=["GET"]),
        Route(d + "/dhcp/{server}/lease", dhcp_lease_plan, methods=["POST"]),
        Route(d + "/dhcp/{server}/network", dhcp_network_plan, methods=["POST"]),
        Route(s + "/clients/{mac}/dhcp", client_dhcp, methods=["GET"]),
        Route(s + "/policy/ntp", site_ntp_policy, methods=["GET", "POST"]),
        Route(s + "/policy/{module}", site_ntp_policy, methods=["GET", "POST"]),
        Route(s + "/networks", site_networks, methods=["GET"]),
        Route(s + "/ipam", site_ipam, methods=["GET"]),
        Route(s + "/ipam/reserve", ipam_reserve_add, methods=["POST"]),
        Route(s + "/ipam/subnets", ipam_subnet_add, methods=["POST"]),
        Route(T + "/ipam", tenant_ipam, methods=["GET"]),
        Route(T + "/ipam/subnets", ipam_subnet_add, methods=["POST"]),
        Route(T + "/ipam/reserve/{rid}", ipam_reserve_del, methods=["DELETE"]),
        Route(T + "/ipam/subnets/{nid}", ipam_subnet_del, methods=["DELETE"]),
        Route(s + "/intent", site_intent_get, methods=["GET"]),
        Route(s + "/intent", site_intent_put, methods=["PUT"]),
        Route(s + "/intent/reconcile", site_intent_reconcile, methods=["POST"]),
        Route(s + "/ssids", site_ssids, methods=["GET"]),
        Route(s + "/ssids", site_ssid_create, methods=["POST"]),
        Route(s + "/ssids/{ssid_id}/ppsk/reveal", site_ssid_ppsk_reveal, methods=["POST"]),
        Route(s + "/ap-groups", site_ap_group, methods=["POST"]),
        Route(s + "/ssids/{ssid_id}", site_ssid_update, methods=["PUT"]),
        Route(s + "/ssids/{ssid_id}", site_ssid_delete, methods=["DELETE"]),
        Route(s + "/wifi/preview", site_wifi_preview, methods=["GET"]),
        Route(s + "/wifi/plan", site_wifi_plan, methods=["POST"]),
        Route(s + "/defaults", site_defaults, methods=["GET", "POST"]),
        Route(s + "/prep", site_prep, methods=["GET"]),
        Route(s + "/prep", site_prep_save, methods=["POST"]),
        Route(s + "/prep/{pid:int}", site_prep_save, methods=["PUT", "DELETE"]),
        Route(s + "/prep/{pid:int}/review", site_prep_review, methods=["GET"]),
        Route(s + "/prep/{pid:int}/file", site_prep_file, methods=["GET"]),
        Route(s + "/prep/{pid:int}/compare", site_prep_compare, methods=["GET"]),
        Route(s + "/defaults/{role}.rsc", site_default_file, methods=["GET"]),
        Route(T + "/factory-passwords", factory_passwords, methods=["GET", "POST"]),
        Route(T + "/factory-passwords/import", factory_passwords_import, methods=["POST"]),
        Route(T + "/factory-passwords/{serial}/reveal", factory_password_reveal, methods=["POST"]),
        Route(T + "/factory-passwords/{serial}", factory_password_delete, methods=["DELETE"]),
        Route(s + "/plans/{module}", generate_plans, methods=["POST"]),
        Route(s + "/topology", topology, methods=["GET"]),
        Route(s + "/clients/timeline", site_clients_timeline, methods=["GET"]),
        Route(s + "/timeline", site_timeline, methods=["GET"]),
        Route(s + "/infra-at", site_infra_at, methods=["GET"]),
        Route(s + "/dash", site_dash, methods=["GET"]),
        Route(s + "/wan", site_wan, methods=["GET"]),
        Route(s + "/wan/scenario", site_wan_scenario, methods=["GET"]),
        Route(s + "/vpn", site_vpn, methods=["GET"]),
        Route(s + "/vpn/servers", site_vpn_server, methods=["POST"]),
        Route(s + "/vpn/servers/{server_id}", site_vpn_server, methods=["PUT", "DELETE"]),
        Route(s + "/vpn/clients", site_vpn_client, methods=["POST"]),
        Route(s + "/vpn/revoke", site_vpn_revoke, methods=["POST"]),
        Route(s + "/vpn/clients/{client_id}", site_vpn_client_edit, methods=["PATCH"]),
        Route(s + "/vpn/invites", site_vpn_invite, methods=["POST"]),
        Route(s + "/vpn/invites/{invite_id}", site_vpn_invite, methods=["DELETE"]),
        Route(s + "/vpn/invites/{invite_id}/code", site_vpn_invite_code, methods=["POST"]),
        Route(s + "/vpn/servers/{server_id}/port-test", site_vpn_port_test, methods=["POST"]),
        Route(s + "/vpn/cloud-off", site_vpn_cloud_off, methods=["POST"]),
        Route(s + "/vpn/history", site_vpn_history, methods=["GET"]),
        Route(s + "/dns", site_dns, methods=["GET"]),
        Route(s + "/s2s", site_s2s, methods=["GET"]),
        Route(s + "/s2s", site_s2s_link, methods=["POST"]),
        Route(s + "/s2s/{link_id}", site_s2s_link, methods=["PUT", "DELETE"]),
        Route(s + "/ipsec", site_ipsec, methods=["GET"]),
        Route(s + "/ipsec", site_ipsec_tunnel, methods=["POST"]),
        Route(s + "/ipsec/ca", site_ipsec_ca, methods=["GET"]),
        Route(s + "/ipsec/{tunnel_id}", site_ipsec_tunnel, methods=["PUT", "DELETE"]),
        Route(s + "/ipsec/{tunnel_id}/renew-cert", site_ipsec_renew, methods=["POST"]),
        Route(s + "/ptmp", site_ptmp, methods=["GET"]),
        Route(s + "/ptmp/role", site_ptmp_role, methods=["PUT"]),
        Route(s + "/ptmp/stations", site_ptmp_station, methods=["POST", "DELETE"]),
        Route(s + "/dns", site_dns_save, methods=["PUT", "PATCH"]),
        Route(s + "/vpn/export", site_vpn_export, methods=["POST"]),
        Route(s + "/wan/scenario", site_wan_plan, methods=["POST"]),
        Route(s + "/zone-policy", site_zone_policy_get, methods=["GET"]),
        Route(s + "/zone-policy", site_zone_policy_put, methods=["PUT"]),
        Route(s + "/security", site_security, methods=["GET"]),
        Route(s + "/traffic", site_traffic, methods=["GET"]),
        Route(s + "/port-traffic", site_port_traffic, methods=["GET"]),
        Route(s + "/port-traffic/port", site_port_detail, methods=["GET"]),
        Route(s + "/availability", site_availability, methods=["GET"]),
        Route(s + "/links", site_links, methods=["GET", "POST"]),
        Route(s + "/ext", site_ext, methods=["GET", "POST"]),
        Route(s + "/ext/probe", site_ext_probe, methods=["POST"]),
        Route(s + "/ext/links/{key}", site_ext_link, methods=["GET"]),
        Route(T + "/ext/{ext_id}", ext_device, methods=["PUT", "DELETE"]),
        Route(s + "/unmanaged", site_unmanaged, methods=["GET"]),
        Route(s + "/unmanaged/{unmanaged_id}", site_unmanaged, methods=["PUT"]),
        Route(T + "/links/{link_id}", link_detail, methods=["GET", "PUT", "DELETE"]),
        Route(s + "/clients", site_clients, methods=["GET"]),
        Route(s + "/wifi", site_wifi, methods=["GET"]),
        Route(s + "/stp", site_stp, methods=["GET"]),
        Route(s + "/infra", site_infra, methods=["GET"]),
        Route(T + "/uplinks", uplinks, methods=["GET"]),
        Route(s + "/upgrade", site_upgrade, methods=["GET", "POST"]),
        Route(s + "/autoupdate", site_autoupdate, methods=["PUT"]),
        Route(T + "/upgrade-jobs/{job_id}/cancel", upgrade_cancel, methods=["POST"]),
        Route(T + "/port-profiles", port_profiles, methods=["GET", "POST"]),
        Route(T + "/client-notes/{mac}", client_note, methods=["PUT"]),
        Route(T + "/client-logos", client_logos, methods=["GET"]),
        Route(T + "/client-logos/{scope}/{key}", client_logo, methods=["GET", "PUT", "DELETE"]),
        Route(T + "/port-profiles/{profile_id}", port_profile_delete, methods=["DELETE"]),
        Route(T + "/port-profiles/{profile_id}", port_profile_update, methods=["PUT"]),
        Route(d + "/tools/{tool}", device_tool, methods=["POST"]),
        Route(d + "/winbox", device_winbox, methods=["GET", "POST"]),
        Route("/api/admin/tenants/{tenant_id}/winbox/{session_id}", winbox_session, methods=["GET", "DELETE"]),
        Route("/api/admin/tenants/{tenant_id}/winbox/{session_id}/extend", winbox_session, methods=["POST"]),
        Route(d + "/bonds", device_bond, methods=["POST"]),
        Route(T + "/ports/bulk", ports_bulk, methods=["POST"]),
        Route(s + "/ports", site_ports, methods=["GET"]),
        Route(s + "/ports/at", site_ports_at, methods=["GET"]),
        Route(s + "/wifi/rogue", site_rogue, methods=["GET", "POST"]),
        Route(s + "/wifi/optimize", site_wifi_optimize, methods=["GET", "POST"]),
        Route(s + "/maintenance", site_maintenance, methods=["GET", "POST"]),
        Route(s + "/maintenance/{window_id}", site_maintenance, methods=["DELETE"]),
        Route(T + "/plans", plan_list, methods=["GET"]),
        Route(T + "/plans/status", plan_status, methods=["GET"]),
        Route(T + "/clients", client_search, methods=["GET"]),
        Route(T + "/alerts", alert_list, methods=["GET"]),
        Route(T + "/alerts/{alert_id}/ack", alert_ack, methods=["POST"]),
        Route(T + "/incidents", incident_list, methods=["GET"]),
        Route(T + "/incidents/{incident_id}/ack", incident_ack, methods=["POST"]),
        Route(T + "/alerts/{alert_id}/mute", alert_mute, methods=["POST"]),
        Route(T + "/alert-mutes/{mute_id}", alert_unmute, methods=["DELETE"]),
        Route(T + "/plans/{plan_id}/approve", plan_approve, methods=["POST"]),
        Route(T + "/plans/{plan_id}/discard", plan_discard, methods=["POST"]),
        Route(T + "/plans/{plan_id}/check", plan_check, methods=["POST"]),
    ]
