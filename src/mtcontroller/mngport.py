"""Emergency access to a managed switch and the printable settings sheet.

Emergency access (MNG port): one port of a switch that the controller keeps as an access port in the management network
and never changes – the port editor, bulk changes, port profiles and LACP all refuse it. When a change cuts the switch
off, the administrator plugs a notebook into that port and reaches the switch by MAC WinBox. The port is part of the
device intent (`device_intent.mng_port`); `switchcfg.build` makes it an access port, the reconcile deploys it.

The settings sheet is what the device has according to the last inventory, laid out for printing: identity, how to get
in, ports, site networks. No secrets – a printed sheet ends up taped inside a rack.
"""
from __future__ import annotations

from typing import Any

from . import inventory, portcfg, portview, switchcfg, takeover
from .db import Database, tenant_scope
from .services import NotFound, ServiceError, audit

NO_AP = "access point volný port nemá – v nouzi se k němu dostaneš ze sítě správy přes MNG port nadřazeného switche"
NO_GW = "brána má pro správu svou zónu (Brána → Správa) – MNG port je jen pro switche"


def _role(d: dict, dev_intent: dict) -> str:
    if d["role"] == "gateway":
        return "gateway"
    return dev_intent.get("role") or (d["role"] if d["role"] in ("switch", "ap") else "switch")


def _refusal(role: str) -> str | None:
    return NO_GW if role == "gateway" else NO_AP if role == "ap" else None


def _bond_members(inv: dict) -> dict[str, str]:
    """{current port name: bond} for every bond on the device (made by hand or by the controller)."""
    return {m: str(b.get("name")) for b in switchcfg._rows(inv, "bonds") for m in switchcfg._members(b.get("slaves"))}


def _load(tx, device_id: Any) -> tuple[dict, dict, dict, dict | None]:
    d = takeover._device(tx, device_id)
    if d["state"] not in ("adopted", "offline"):
        raise NotFound("zařízení neexistuje nebo není adoptované")
    inv = inventory.load(tx, device_id)
    dev_intent = takeover.load_device_intent(tx, device_id)
    site_intent = takeover.load_intent(tx, d["site_id"]) if d["site_id"] else None
    return d, inv, dev_intent, site_intent


def view(db: Database, tenant_id: Any, device_id: Any) -> dict:
    """What the emergency access dialog shows: the chosen port and every physical port with whether it can be chosen.
    Port states: "mng" (the chosen one), "free", "used" (something is connected – can be chosen, with a warning),
    "blocked" (uplink or LACP member – cannot be chosen; `why` says which)."""
    with tenant_scope(db, tenant_id) as tx:
        d, inv, dev_intent, site_intent = _load(tx, device_id)
        role = _role(d, dev_intent)
        conn = portview.connected(inv, portview.recent_clients(tx, device_id), portview.managed_roles(tx)) if inv else {}
    out: dict[str, Any] = {"device": d["identity"] or d["serial"], "model": d["model"], "role": role,
                           "managed": d["managed_at"] is not None, "mng_port": dev_intent.get("mng_port"),
                           "refused": _refusal(role), "network": None, "ports": []}
    if not site_intent:
        out["refused"] = out["refused"] or "lokalita nemá sítě – nejdřív je zadej v záměru lokality"
        return out
    mg = int(site_intent["mgmt_vlan"])
    net = next((n for n in site_intent["networks"] if n["vlan_id"] == mg), None)
    out["network"] = {"name": (net or {}).get("name") or "management", "vlan_id": mg}
    if not inv:
        out["refused"] = out["refused"] or "inventura zařízení zatím neproběhla"
        return out
    uplink = switchcfg.mgmt_path(inv)["uplink"]
    in_bond = _bond_members(inv)
    running = {str(i.get("name")): switchcfg._true(i.get("running")) for i in switchcfg._rows(inv, "interfaces")}
    for p in switchcfg.physical_ports(inv):
        name = p["name"]
        item: dict[str, Any] = {"port": name, "default": p["port"], "sfp": not p["port"].startswith("ether")}
        if p["port"] == uplink:
            item.update(state="blocked", why="uplink")
        elif name in in_bond:
            item.update(state="blocked", why="lacp", bond=in_bond[name])
        elif name == dev_intent.get("mng_port"):
            item["state"] = "mng"
        elif running.get(name) or name in conn:
            item.update(state="used", connected=(conn.get(name) or {}).get("name"))
        else:
            item["state"] = "free"
        out["ports"].append(item)
    return out


def set_port(db: Database, tenant_id: Any, device_id: Any, port: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Chooses (or with None removes) the emergency access port. An exception the port had goes away – the port now
    belongs to the management network. Deploying is the caller's job (the reconcile of this device)."""
    from . import intent

    port = str(port) if port not in (None, "") else None
    with tenant_scope(db, tenant_id) as tx:
        d, inv, old, site_intent = _load(tx, device_id)
        if port is not None:
            no = _refusal(_role(d, old))
            if no:
                raise ServiceError(no)
            if not site_intent:
                raise ServiceError("lokalita nemá sítě")
            if not inv:
                raise ServiceError("inventura zařízení zatím neproběhla")
            names = {p["name"]: p["port"] for p in switchcfg.physical_ports(inv)}
            if port not in names:
                raise ServiceError(f"port {port} na zařízení není")
            if names[port] == switchcfg.mgmt_path(inv)["uplink"]:
                raise ServiceError(f"{port} je uplink – MNG port musí být jiný")
            bond = _bond_members(inv).get(port)
            if bond:
                raise ServiceError(f"{port} je členem LACP {bond} – MNG port musí být samostatný port")
        if port == old.get("mng_port"):
            return {"mng_port": port, "changed": False, "site_id": d["site_id"], "managed": d["managed_at"] is not None}
        data = {**old, "ports": {k: v for k, v in (old["ports"] or {}).items() if k != port}, "mng_port": port}
        names_now = {p["name"] for p in switchcfg.physical_ports(inv)} if inv else None
        try:
            new = intent.validate_device(data, site_intent, names_now or None)
        except intent.IntentError as e:
            raise ServiceError(str(e)) from e
        if not (old["mgmt"] or {}).get("mode"):
            new["mgmt"] = {}
        takeover.save_device_intent(tx, tenant_id, device_id, new, user_id)
        audit(tx, "device.mng_port", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              before={"mng_port": old.get("mng_port")}, after={"mng_port": port}, ip=ip)
    return {"mng_port": port, "changed": True, "site_id": d["site_id"], "managed": d["managed_at"] is not None}


# --- the printable settings sheet ---------------------------------------------------------------------------------

def _port_row(inv: dict, name: str, frame_types: dict[str, str]) -> dict:
    st = portcfg.port_state(inv, name)
    if st["disabled"]:
        mode = "off"
    elif st["bridge"] is None:
        mode = "routed"
    elif st["tagged"] or st["tagged_locked"]:
        mode = "trunk"
    else:
        mode = "access"
    tagged_only = frame_types.get(name) == switchcfg.FT_TRUNK_TAGGED
    return {"ports": [name], "mode": mode, "untagged": None if tagged_only or mode in ("off", "routed") else st["pvid"],
            "tagged": [int(v) for v in st["tagged"]] if mode == "trunk" else [],
            "comment": str(st["comment"] or ""), "slaves": st["slaves"], "lacp": st["is_bond"]}


def _plain(r: dict) -> bool:
    return not (r["connected"] or r["comment"] or r["mng"] or r["uplink"] or r["lacp"])


def sheet(db: Database, tenant_id: Any, device_id: Any) -> dict:
    """The settings sheet: the state from the last inventory. Neighbouring ports with the same settings and nothing
    on them are folded into one row."""
    with tenant_scope(db, tenant_id) as tx:
        d, inv, dev_intent, site_intent = _load(tx, device_id)
        if not inv:
            raise ServiceError("inventura zařízení zatím neproběhla")
        row = tx.fetchone(
            """SELECT d.serial, d.ros_version, d.inventory_at, d.backup_at, s.name AS site, t.name AS tenant
               FROM device d LEFT JOIN site s ON s.id = d.site_id JOIN tenant t ON t.id = d.tenant_id
               WHERE d.id = %(d)s""", {"d": str(device_id)})
        conn = portview.connected(inv, portview.recent_clients(tx, device_id), portview.managed_roles(tx))
        last = tx.fetchone(
            """SELECT summary, finished_at FROM config_plan WHERE device_id = %(d)s AND status = 'applied'
               ORDER BY finished_at DESC NULLS LAST LIMIT 1""", {"d": str(device_id)})
    role = _role(d, dev_intent)
    path = switchcfg.mgmt_path(inv)
    names = {p["port"]: p["name"] for p in switchcfg.physical_ports(inv)}
    uplink = names.get(path["uplink"], path["uplink"]) if path["uplink"] else None
    mng = dev_intent.get("mng_port") if not _refusal(role) else None
    in_bond = _bond_members(inv)
    ft = {str(b.get("interface")): str(b.get("frame-types") or "") for b in switchcfg._rows(inv, "bridge_ports")
          if not switchcfg._true(b.get("dynamic"))}
    rows: list[dict] = []
    ifaces = [i for i in switchcfg._rows(inv, "interfaces") if i.get("type") in ("ether", "bond")]
    for i in sorted(ifaces, key=lambda x: (x.get("type") == "bond", portcfg._port_key(str(x.get("name"))))):
        name = str(i.get("name"))
        if name in in_bond:
            continue
        r = _port_row(inv, name, ft)
        up = name == uplink or (r["lacp"] and uplink in r["slaves"])
        c = next((conn[x] for x in [name, *r["slaves"]] if x in conn), None)
        r.update(connected=(c or {}).get("name"), mng=name == mng, uplink=up)
        prev = rows[-1] if rows else None
        if (prev and _plain(prev) and _plain(r)
                and all(prev[k] == r[k] for k in ("mode", "untagged", "tagged"))):
            prev["ports"].append(name)
        else:
            rows.append(r)
    nets = ([{"name": n["name"], "vlan_id": n["vlan_id"], "subnet": n.get("subnet"), "purpose": n.get("purpose")}
             for n in site_intent["networks"]] if site_intent
            else [{"name": v.get("name"), "vlan_id": int(k), "subnet": None, "purpose": None}
                  for k, v in sorted(portview.vlan_names(inv).items(), key=lambda kv: int(kv[0])) if str(k).isdigit()])
    mg = int(site_intent["mgmt_vlan"]) if site_intent else None
    mw = inv.get("mac_winbox") if isinstance(inv.get("mac_winbox"), dict) else {}
    mac = next((str(i.get("mac-address")) for i in switchcfg._rows(inv, "interfaces")
                if i.get("name") == switchcfg.BRIDGE and i.get("mac-address")), None) or \
        next((str(i.get("mac-address")) for i in ifaces if i.get("mac-address")), None)
    return {
        "device": {"name": d["identity"] or d["serial"], "model": d["model"], "serial": row["serial"],
                   "ros_version": row["ros_version"], "site": row["site"], "tenant": row["tenant"], "role": role,
                   "managed": d["managed_at"] is not None, "inventory_at": row["inventory_at"],
                   "backup_at": row["backup_at"], "mac": mac},
        "mgmt": {"address": path.get("address"), "gateway": path.get("gateway"), "dns": path.get("dns") or [],
                 "mode": path.get("mode"), "vlan_id": mg,
                 "network": next((n["name"] for n in nets if n["vlan_id"] == mg), None)},
        "uplink": {"port": uplink, "to": (conn.get(uplink) or {}).get("name")} if uplink else None,
        "mng_port": mng,
        # how MAC WinBox is allowed today (None = the inventory does not know yet)
        "mac_winbox": mw.get("allowed-interface-list"),
        "ports": rows, "networks": nets,
        "last_change": {"summary": last["summary"], "at": last["finished_at"]} if last else None,
    }
