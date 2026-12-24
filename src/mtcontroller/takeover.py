"""Managed mode (F5a): site intent, clean takeover of devices and reconciling with the intent.

The takeover goes as a plan (module 'takeover') the same way as other changes:
draft → approval → apply_plan command. Differences:
- the command makes a backup, downloads the bootstrap (/api/checkin/bootstrap) and after ack resets the configuration
  with run-after-reset=bootstrap;
- the bootstrap sets up the revert from the backup, the configuration and management by the controller again;
- the confirmation comes when the device reports with the bootstrap running (mark tk=1) and with the tunnel running;
  after confirmation the device is managed (device.managed_at).
The reconcile (module 'switch') computes the difference of the model against the inventory of the managed device and
goes through commit-confirm like a port change.
"""

from __future__ import annotations

import re

from typing import Any

from . import dhcpguard, intent, inventory, portview, regional, routeros, switchcfg
from .config import Settings
from .db import Database, Tx, tenant_scope
from .security import SecretBox, random_password
from .services import NotFound, ServiceError, _s, audit, get_secret, put_secret

INTENT_MODULE = "intent"
TAKEOVER = "takeover"
SWITCH = "switch"
FRESH_MINUTES = 15  # takeover only from a fresh inventory
BASIS_SECTIONS = ["ethernet", "bridges", "bridge_ports", "bridge_vlans", "vlans", "addresses", "dhcp_client",
                  "dhcp_servers", "fw_filter", "fw_nat"]
PLACEHOLDER = "********"


# --- site intent ----------------------------------------------------------------------------

def load_intent(tx: Tx, site_id: Any) -> dict | None:
    r = tx.fetchone("SELECT data FROM site_policy WHERE site_id = %(s)s AND module = %(m)s",
                    {"s": str(site_id), "m": INTENT_MODULE})
    return r["data"] if r else None


def _site_devices(tx: Tx, site_id: Any) -> list[dict]:
    return tx.fetchall(
        """SELECT id, serial, identity, model, role::text AS role, ros_version, state, managed_at
           FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline') ORDER BY identity, serial""",
        {"s": str(site_id)})


def site_intent_view(db: Database, tenant_id: Any, site_id: Any) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        cur = load_intent(tx, site_id)
        devs = _site_devices(tx, site_id)
        invs = {str(d["id"]): inventory.load(tx, d["id"]) for d in devs}
        ssids = list_ssids(tx, site_id)
        groups = {str(r["device_id"]): r["ap_group"] for r in tx.fetchall(
            """SELECT i.device_id, i.ap_group FROM device_intent i JOIN device d ON d.id = i.device_id
               WHERE d.site_id = %(s)s""", {"s": str(site_id)})}
    observed = dhcpguard.site_networks(devs, invs)["networks"]
    from .packages import chip
    from .wificfg import supports_wifi

    return {
        "ssids": ssids,
        "intent": cur,
        "suggested": None if cur else intent.from_observed(observed),
        "purposes": intent.PURPOSES,
        "devices": [{"id": str(d["id"]), "name": d["identity"] or d["serial"], "model": d["model"], "role": d["role"],
                     "managed": d["managed_at"] is not None, "wifi": supports_wifi(invs[str(d["id"])]),
                     "chip": chip(invs[str(d["id"])]), "ap_group": groups.get(str(d["id"])),
                     "state": d["state"]} for d in devs],
    }


def set_site_intent(db: Database, tenant_id: Any, site_id: Any, data: dict, user_id: Any = None,
                    ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        old = load_intent(tx, site_id)
        if "wifi" not in data and old and old.get("wifi"):
            data = dict(data, wifi=old["wifi"])  # saving networks must not delete the Wi-Fi settings
        elif isinstance(data.get("wifi"), dict) and "groups" not in data["wifi"] and old and old.get("wifi"):
            # Wi-Fi settings without AP groups do not delete the groups
            data = dict(data, wifi=dict(data["wifi"], groups=old["wifi"].get("groups") or []))
        try:
            new = intent.validate(data)
        except intent.IntentError as e:
            raise ServiceError(str(e)) from e
        host = new["wifi"]["capsman_device_id"]
        if host and not tx.fetchone(
                """SELECT 1 FROM device WHERE id = %(d)s AND site_id = %(s)s AND managed_at IS NOT NULL
                   AND state IN ('adopted', 'offline')""", {"d": host, "s": str(site_id)}):
            raise ServiceError("CAPsMAN může běžet jen na řízeném zařízení této lokality")
        vids = {n["vlan_id"] for n in new["networks"]}
        used = ssid_vlans(tx, site_id)
        if used - vids:
            raise ServiceError(f"síť VLAN {', '.join(map(str, sorted(used - vids)))} používá Wi-Fi (SSID) – nejdřív ho uprav")
        if old:
            # the management VLAN of managed devices must not change (the devices would not report)
            managed = tx.fetchone("SELECT count(*) AS n FROM device WHERE site_id = %(s)s AND managed_at IS NOT NULL",
                                  {"s": str(site_id)})["n"]
            if managed and (old["mgmt_vlan"] != new["mgmt_vlan"] or old["mgmt_native"] != new["mgmt_native"]):
                raise ServiceError("management síť nelze změnit, dokud jsou na lokalitě řízená zařízení")
        gone = ({g["id"] for g in ((old or {}).get("wifi") or {}).get("groups") or []}
                - {g["id"] for g in new["wifi"]["groups"]})
        for g in sorted(gone):
            # a removed AP group: SSIDs stop listing it, its APs are "without a group"
            tx.execute("UPDATE site_ssid SET groups = groups - %(g)s WHERE site_id = %(s)s AND groups ? %(g)s",
                       {"g": g, "s": str(site_id)})
            tx.execute("""UPDATE device_intent SET ap_group = NULL WHERE ap_group = %(g)s
                          AND device_id IN (SELECT id FROM device WHERE site_id = %(s)s)""", {"g": g, "s": str(site_id)})
        tx.execute(
            """INSERT INTO site_policy (tenant_id, site_id, module, data, updated_by)
               VALUES (%(t)s, %(s)s, %(m)s, %(d)s, %(u)s)
               ON CONFLICT (site_id, module) DO UPDATE
                 SET data = EXCLUDED.data, updated_by = EXCLUDED.updated_by, updated_at = now()""",
            {"t": str(tenant_id), "s": str(site_id), "m": INTENT_MODULE, "d": new, "u": _s(user_id)})
        audit(tx, "site.intent", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before=old, after=new, ip=ip)
    return new


# --- device exceptions -------------------------------------------------------------------------------

def load_device_intent(tx: Tx, device_id: Any) -> dict:
    r = tx.fetchone("SELECT ports, mgmt, role, internet, bonds, mng_port FROM device_intent WHERE device_id = %(d)s",
                    {"d": str(device_id)})
    return ({"ports": r["ports"], "mgmt": r["mgmt"], "role": r["role"], "internet": bool(r["internet"]),
             "bonds": r["bonds"] or [], "mng_port": r["mng_port"]} if r
            else {"ports": {}, "mgmt": {}, "role": None, "internet": False, "bonds": [], "mng_port": None})


def save_device_intent(tx: Tx, tenant_id: Any, device_id: Any, new: dict, user_id: Any = None) -> None:
    tx.execute(
        """INSERT INTO device_intent (tenant_id, device_id, ports, mgmt, role, bonds, mng_port, updated_by)
           VALUES (%(t)s, %(d)s, %(p)s, %(m)s, %(r)s, %(b)s, %(g)s, %(u)s)
           ON CONFLICT (device_id) DO UPDATE SET ports = EXCLUDED.ports, mgmt = EXCLUDED.mgmt,
               role = EXCLUDED.role, bonds = EXCLUDED.bonds, mng_port = EXCLUDED.mng_port,
               updated_by = EXCLUDED.updated_by, updated_at = now()""",
        {"t": str(tenant_id), "d": str(device_id), "p": new["ports"], "m": new["mgmt"], "r": new["role"],
         "b": new.get("bonds") or [], "g": new.get("mng_port"), "u": _s(user_id)})


def set_device_intent(db: Database, tenant_id: Any, device_id: Any, data: dict, user_id: Any = None,
                      ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        dev = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s AND state IN ('adopted', 'offline')",
                          {"d": str(device_id)})
        if not dev:
            raise NotFound("zařízení neexistuje nebo není adoptované")
        site_intent = load_intent(tx, dev["site_id"]) if dev["site_id"] else None
        inv = inventory.load(tx, device_id, ["ethernet"])
        names = {p["name"] for p in switchcfg.physical_ports(inv)}
        old = load_device_intent(tx, device_id)
        if "bonds" not in data:
            # the exceptions form does not send bonds – they stay
            data = {**data, "bonds": old["bonds"]}
        # the emergency access port has its own dialog (set_mng_port) – the exceptions form never changes it
        data = {**data, "mng_port": old.get("mng_port")}
        try:
            new = intent.validate_device(data, site_intent, names or None)
        except intent.IntentError as e:
            raise ServiceError(str(e)) from e
        if not (data.get("mgmt") or {}).get("mode"):
            new["mgmt"] = {}
        save_device_intent(tx, tenant_id, device_id, new, user_id)
        audit(tx, "device.intent", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              before=old, after=new, ip=ip)
    return new


def _as_is_intent(tx: Tx, device_id: Any, d: dict, inv: dict, model: dict, only: list[str] | None,
                  bonds: list[str] | None = None, every: bool = False) -> tuple[dict, dict, dict, dict | None]:
    """The device intent with ports "as they are" (switchcfg.ports_as_is) as exceptions and hand-made bonds
    (switchcfg.bonds_as_is) as intent bonds – nothing is saved: (ports found, bonds found, old intent, new intent or
    None when there is nothing to take). `every` = also ports that already have an exception or a neighbour."""
    site_intent = load_intent(tx, d["site_id"]) or {}
    found = switchcfg.ports_as_is(inv, site_intent, model, every)
    if only is not None:
        found = {k: v for k, v in found.items() if k in set(only)}
    hb = switchcfg.bonds_as_is(inv, site_intent, model)
    hb = {k: v for k, v in hb.items() if k in set(bonds or [])}
    old = load_device_intent(tx, device_id)
    if not found and not hb:
        return {}, {}, old, None
    data = {**old, "ports": {**(old["ports"] or {}), **{k: v["exception"] for k, v in found.items()}},
            "bonds": list(old.get("bonds") or []) + [v["bond"] for v in hb.values()]}
    names = {p["name"] for p in switchcfg.physical_ports(inv)}
    try:
        new = intent.validate_device(data, site_intent, names or None)
    except intent.IntentError as e:
        raise ServiceError(str(e)) from e
    new["mgmt"] = old["mgmt"] or {}
    new["internet"] = old.get("internet")
    return found, hb, old, new


def _merge_as_is(tx: Tx, tenant_id: Any, device_id: Any, d: dict, inv: dict, model: dict, only: list[str] | None,
                 user_id: Any, ip: str | None, why: str, bonds: list[str] | None = None, every: bool = False) -> dict:
    """Saves ports "as they are" as device exceptions and bonds made by hand as intent bonds (`_as_is_intent`).
    Returns {port or bond: item} saved."""
    found, hb, old, new = _as_is_intent(tx, device_id, d, inv, model, only, bonds, every)
    if new is None:
        return {}
    save_device_intent(tx, tenant_id, device_id, new, user_id)
    audit(tx, "device.intent_as_is", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
          before={"ports": {k: (old["ports"] or {}).get(k) for k in found}},
          after={"ports": {k: v["exception"] for k, v in found.items()}, "bonds": [v["bond"] for v in hb.values()],
                 "why": why}, ip=ip)
    return {**found, **hb}


def ports_as_is(db: Database, tenant_id: Any, device_id: Any) -> dict:
    """What the device has today and the model would change only because nothing announced itself on it (a server with
    VLANs) or the intent does not know it (a bond made by hand) – with what it is now and what the model would make."""
    with tenant_scope(db, tenant_id) as tx:
        d = _device(tx, device_id)
        inv = inventory.load(tx, device_id)
        model, _di = _model(tx, d, inv)
        if model is None or not inv:
            return {"ports": [], "bonds": []}
        site_intent = load_intent(tx, d["site_id"]) or {}
        found = switchcfg.ports_as_is(inv, site_intent, model)
        hb = switchcfg.bonds_as_is(inv, site_intent, model)
    return {"ports": [{"port": k, **v} for k, v in sorted(found.items(), key=lambda kv: switchcfg._nat_key(kv[0]))],
            "bonds": [{"name": k, "ports": v["bond"]["ports"], "now": v["now"]} for k, v in sorted(hb.items())]}


def adopt_ports_as_is(db: Database, tenant_id: Any, device_id: Any, ports: Any, user_id: Any = None,
                      ip: str | None = None, bonds: Any = None) -> dict:
    """Takes the selected ports as they are into the device exceptions and the selected hand-made bonds into the
    intent bonds (the reconcile, or the clean configuration of a takeover, then keeps them)."""
    ports = ports if isinstance(ports, list) else []
    bonds = bonds if isinstance(bonds, list) else []
    if (not ports and not bonds) or len(ports) > 128 or len(bonds) > 16:
        raise ServiceError("vyber porty, které se mají převzít")
    with tenant_scope(db, tenant_id) as tx:
        d = _device(tx, device_id)
        inv = inventory.load(tx, device_id)
        model, _di = _model(tx, d, inv)
        if model is None or not inv:
            raise ServiceError("lokalita nemá záměr nebo zařízení nemá inventuru")
        saved = _merge_as_is(tx, tenant_id, device_id, d, inv, model, [str(p) for p in ports], user_id, ip, "proposal",
                             [str(b) for b in bonds])
    if not saved:
        raise ServiceError("vybrané porty už odpovídají záměru – není co převzít")
    return {"saved": sorted(saved, key=switchcfg._nat_key), "site_id": str(d["site_id"])}


# --- managed gateway: WAN and DHCP settings -------------------------------------------------------------------

GATEWAY = "gateway"


def load_gateway(tx: Tx, site_id: Any, device_id: Any = None) -> dict | None:
    """Site gateway settings (site_policy `gateway`); with `device_id` only when they belong to this device."""
    r = tx.fetchone("SELECT data FROM site_policy WHERE site_id = %(s)s AND module = %(m)s",
                    {"s": str(site_id), "m": GATEWAY})
    data = (r or {}).get("data")
    if not data or (device_id is not None and str(data.get("device_id")) != str(device_id)):
        return None
    return data


def _save_gateway(tx: Tx, tenant_id: Any, site_id: Any, data: dict, user_id: Any) -> None:
    tx.execute("""INSERT INTO site_policy (tenant_id, site_id, module, data, updated_by)
                  VALUES (%(t)s, %(s)s, %(m)s, %(d)s, %(u)s)
                  ON CONFLICT (site_id, module) DO UPDATE SET data = EXCLUDED.data, updated_by = EXCLUDED.updated_by,
                      updated_at = now()""",
               {"t": str(tenant_id), "s": str(site_id), "m": GATEWAY, "d": data, "u": _s(user_id)})


def gateway_view(db: Database, box: SecretBox, tenant_id: Any, device_id: Any) -> dict:
    """Gateway settings for the form: WAN, DHCP per network, device ports, proposed zones."""
    with tenant_scope(db, tenant_id) as tx:
        d = _device(tx, device_id)
        if not d["site_id"]:
            raise ServiceError("zařízení není v lokalitě")
        inv = inventory.load(tx, device_id)
        site_intent = load_intent(tx, d["site_id"])
        other = load_gateway(tx, d["site_id"])
        mine = other if other and str(other.get("device_id")) == str(device_id) else None
        has_pw = get_secret(tx, box, device_id, "wan_password") is not None
        taken = None
        if other and not mine:
            o = tx.fetchone("SELECT identity, serial FROM device WHERE id = %(d)s", {"d": str(other.get("device_id"))})
            taken = (o["identity"] or o["serial"]) if o else None
    gw = mine or {"wan": {"port": None, "mode": "dhcp", "vlan": None}, "dhcp": {}}
    path = switchcfg.mgmt_path(inv) if inv else {"uplink": None}
    out: dict[str, Any] = {
        "configured": mine is not None, "role": d["role"], "managed": d["managed_at"] is not None,
        "wan": {**gw["wan"], "has_password": has_pw}, "dhcp": gw.get("dhcp") or {},
        "ports": [{"name": p["name"], "port": p["port"]} for p in switchcfg.physical_ports(inv)] if inv else [],
        "wan_guess": path.get("uplink"), "other_gateway": taken, "networks": [], "zones": {}, "policies": [],
    }
    if site_intent:
        from . import gwcfg

        part, _b, _w = gwcfg.plan(site_intent, gw, gw["wan"].get("port") or path.get("uplink"),
                                  int(site_intent["mgmt_vlan"]))
        out["networks"] = [{"vid": n["vlan_id"], "name": n["name"], "purpose": n.get("purpose"), "subnet": n.get("subnet"),
                            "plan": next((x for x in part["nets"] if x["vid"] == int(n["vlan_id"])), None)}
                           for n in site_intent["networks"]]
        out["zones"], out["policies"] = part["zones"], part["policies"]
    from . import ipv6gw

    out["ipv6"] = gw.get("ipv6") or {"mode": "off"}
    out["ipv6_managed"] = gw.get("ipv6") is not None
    out["ipv6_status"] = ipv6gw.status(inv or {}, gw.get("ipv6")) if inv else None
    return out


def set_gateway(db: Database, box: SecretBox, tenant_id: Any, device_id: Any, data: dict, user_id: Any = None,
                ip: str | None = None) -> dict:
    """Stores the gateway settings (WAN, DHCP). The PPPoE password goes into the device secret, not into the settings."""
    from . import gwcfg

    with tenant_scope(db, tenant_id) as tx:
        d = _device(tx, device_id)
        if not d["site_id"]:
            raise ServiceError("zařízení není v lokalitě")
        if d["role"] != "gateway":
            raise ServiceError("zařízení nemá roli brána – nejdřív mu ji nastav")
        cur = load_gateway(tx, d["site_id"])
        if cur and str(cur.get("device_id")) != str(device_id):
            o = tx.fetchone("SELECT managed_at FROM device WHERE id = %(d)s AND site_id = %(s)s",
                            {"d": str(cur.get("device_id")), "s": str(d["site_id"])})
            if o and o["managed_at"] is not None:
                raise ServiceError("lokalita už řízenou bránu má – brána může být jen jedna")
            cur = None
        try:
            new = gwcfg.validate(data, cur)
        except gwcfg.GatewayError as e:
            raise ServiceError(str(e)) from e
        new["device_id"] = str(device_id)
        inv = inventory.load(tx, device_id, ["ethernet"])
        known = {p["name"]: p["port"] for p in switchcfg.physical_ports(inv)} | \
                {p["port"]: p["port"] for p in switchcfg.physical_ports(inv)}
        if new["wan"]["port"]:
            if known and new["wan"]["port"] not in known:
                raise ServiceError(f"WAN port {new['wan']['port']} na zařízení není")
            new["wan"]["port"] = known.get(new["wan"]["port"], new["wan"]["port"])
        if d["managed_at"] is not None and cur and (cur.get("wan") or {}) != new["wan"]:
            raise ServiceError("WAN řízené brány zatím změnit nejde (jen při převzetí) – změna WAN za provozu přijde "
                               "s druhou linkou (dual-WAN)")
        pw = (data.get("wan") or {}).get("password")
        if new["wan"]["mode"] == "pppoe":
            if pw:
                if not re.fullmatch(r"[\x20-\x7e]{1,128}", str(pw)):
                    raise ServiceError("heslo PPPoE: jen znaky ASCII, max 128")
                put_secret(tx, box, tenant_id, device_id, "wan_password", str(pw))
            elif get_secret(tx, box, device_id, "wan_password") is None:
                raise ServiceError("zadej heslo PPPoE")
        _save_gateway(tx, tenant_id, d["site_id"], new, user_id)
        audit(tx, "gateway.set", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              before=cur, after=new, ip=ip)
    return new


# --- firewall: zone matrix of the managed gateway ------------------------------------------------------------------

def _zone_gateway(tx: Tx, site_id: Any) -> tuple[dict | None, dict | None, str | None]:
    """(gateway settings, device, why it cannot be edited)."""
    gw = load_gateway(tx, site_id)
    if not gw or not gw.get("device_id"):
        return None, None, "Úpravy jdou jen na bráně, kterou controller řídí (převzetí zařízení v roli Brána)."
    d = tx.fetchone("""SELECT id, serial, identity, model, role::text AS role, state, site_id, managed_at, inventory_at
                       FROM device WHERE id = %(d)s AND site_id = %(s)s""", {"d": str(gw["device_id"]), "s": str(site_id)})
    if not d or d["role"] != "gateway":
        return gw, None, "Úpravy jdou jen na bráně, kterou controller řídí (převzetí zařízení v roli Brána)."
    if d["managed_at"] is None:
        return gw, d, "Brána zatím není převzatá – firewall na ní controller nespravuje."
    return gw, d, None


def zone_policy_view(db: Database, tenant_id: Any, site_id: Any) -> dict:
    """Zone matrix of the managed gateway for editing: cells (action, exceptions, default state), zones, services."""
    from . import fwmatrix, gwcfg

    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        gw, d, why = _zone_gateway(tx, site_id)
        out: dict[str, Any] = {"gateway": None, "editable": False, "reason": why, "zones": [], "members": {},
                               "cells": {}, "services": list(fwmatrix.SERVICE_PRESETS), "warnings": []}
        if d is not None:
            out["gateway"] = {"id": str(d["id"]), "name": d["identity"] or d["serial"], "managed": d["managed_at"] is not None}
        site_intent = load_intent(tx, site_id)
        if gw is None or d is None or not site_intent:
            return out
        inv = inventory.load(tx, d["id"], ["ethernet", "addresses", "routes_default", "dhcp_client", "neighbors"])
        part, _b, warns = gwcfg.plan(site_intent, gw, (gw.get("wan") or {}).get("port") or switchcfg.mgmt_path(inv).get("uplink"),
                                     int(site_intent["mgmt_vlan"]))
    out.update(editable=why is None, zones=list(part["zones"]), members=part["zones"], cells=part["cells"],
               warnings=[w for w in warns if w.startswith("úprava firewallu")])
    return out


def set_zone_cell(db: Database, settings: Settings, tenant_id: Any, site_id: Any, src: str, dst: str,
                  cell: dict | None, *, preview: bool = False, user_id: Any = None, ip: str | None = None) -> dict:
    """Edit of one matrix cell (cell None = reset to default). preview = only compute the commands (stores nothing);
    otherwise stores into the gateway settings and writes an audit – the deployment (a plan with automatic revert) is started by the caller."""
    from . import gwcfg
    from .netsvc import device_view

    ctl = device_view(db, settings) if preview else None
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        gw, d, why = _zone_gateway(tx, site_id)
        if why:
            raise ServiceError(why)
        try:
            new = gwcfg.set_cell(gw, str(src), str(dst), cell)
        except gwcfg.GatewayError as e:
            raise ServiceError(str(e)) from e
        dd = _device(tx, d["id"])
        inv = inventory.load(tx, d["id"])
        model, _di = _model(tx, dd, inv, ctl=ctl, gateway=new)
        if model is None:
            raise ServiceError("lokalita nemá záměr")
        if src not in model["gw"]["zones"] or dst not in model["gw"]["zones"]:
            raise ServiceError(f"zóna {src if src not in model['gw']['zones'] else dst} na bráně není")
        key = gwcfg.policy_key(src, dst)
        if preview:
            if not inv:
                raise ServiceError("brána zatím nemá inventuru")
            r = switchcfg.reconcile(inv, model)
            return {"changes": r["changes"], "danger": r["danger"], "apply": r["apply"], "revert": r["revert"],
                    "blockers": model["blockers"],
                    "cell": model["gw"]["cells"].get(key)}
        before = (gw.get("policy") or {}).get(key)
        _save_gateway(tx, tenant_id, site_id, new, user_id)
        audit(tx, "firewall.zone_cell", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={key: before}, after={key: (new.get("policy") or {}).get(key)}, ip=ip)
        return {"device_id": str(d["id"]), "cell": model["gw"]["cells"].get(key)}


# --- takeover model and preview ---------------------------------------------------------------------------

def _device(tx: Tx, device_id: Any) -> dict:
    d = tx.fetchone(
        """SELECT id, serial, identity, model, role::text AS role, state, site_id, managed_at, inventory_at,
                  api_cert_fingerprint, (inventory_at > now() - make_interval(mins => %(m)s)) AS fresh
           FROM device WHERE id = %(d)s""", {"d": str(device_id), "m": FRESH_MINUTES})
    if not d:
        raise NotFound("zařízení neexistuje")
    return d


def _model(tx: Tx, d: dict, inv: dict, dev_intent: dict | None = None, ctl: dict | None = None,
           gateway: dict | None = None) -> tuple[dict | None, dict]:
    """Model of the target configuration of a managed device. `ctl` = netsvc.device_view: NTP always from the controller,
    DNS from the administration (without `ctl` – a preview without settings – the site NTP policy stays)."""
    site_intent = load_intent(tx, d["site_id"]) if d["site_id"] else None
    if not site_intent:
        return None, {}
    pol = tx.fetchone("SELECT data FROM site_policy WHERE site_id = %(s)s AND module = 'ntp'", {"s": str(d["site_id"])})
    ntp_pol = (pol or {}).get("data") or {"upstream": regional.ntp_servers(), "timezone": regional.timezone()}
    dev_intent = dev_intent if dev_intent is not None else load_device_intent(tx, d["id"])
    role = dev_intent.get("role") or (d["role"] if d["role"] in ("switch", "ap") else "switch")
    gw = None
    if d["role"] == "gateway":
        role = "gateway"
        gw = gateway if gateway is not None else (load_gateway(tx, d["site_id"], d["id"]) or {})
        from . import dnsrec, ipsec, s2s, vpn

        gw = {**gw, "vpn": vpn.model_servers(tx, d["site_id"]), "dns_records": dnsrec.model(tx, d["site_id"]),
              "s2s": s2s.model(tx, d["site_id"]), "ipsec": ipsec.model(tx, d["site_id"])}
    if ctl:
        ntp_pol = {**ntp_pol, "upstream": ctl["ntp"]}
    model = switchcfg.build(inv, site_intent, dev_intent, model_name=d["model"] or "",
                            identity=d["identity"] or d["serial"], ntp=ntp_pol, role=role,
                            cap_manager=capsman_identity(tx, site_intent),
                            dns=(ctl or {}).get("dns") or None, ntp_ctl=bool(ctl),
                            isolate=(ctl["ntp"] + ctl["dns"]) if ctl and ctl.get("isolate") and not dev_intent.get("internet")
                            and gw is None else None, gateway=gw,
                            # not managed yet = the model of a takeover: a clean configuration after a reset
                            clean="managed_at" in d and d["managed_at"] is None)
    return model, dev_intent


def capsman_identity(tx: Tx, site_intent: dict) -> str | None:
    """Device identity with the site CAPsMAN (the CAP sticks only to it)."""
    host = ((site_intent or {}).get("wifi") or {}).get("capsman_device_id")
    if not host:
        return None
    r = tx.fetchone("SELECT identity, serial FROM device WHERE id = %(d)s AND state IN ('adopted', 'offline')",
                    {"d": host})
    return (r["identity"] or r["serial"]) if r else None


def preview(db: Database, tenant_id: Any, device_id: Any, ctl: dict | None = None) -> dict:
    """What the takeover will do: configuration class, what goes away, port roles, VLANs, obstacles."""
    with tenant_scope(db, tenant_id) as tx:
        d = _device(tx, device_id)
        inv = inventory.load(tx, device_id)
        model, dev_intent = _model(tx, d, inv, ctl=ctl)
        site_intent = (load_intent(tx, d["site_id"]) or {}) if d["site_id"] else {}
        cap_host = capsman_identity(tx, site_intent) if d["site_id"] else None
        cap_id = (site_intent.get("wifi") or {}).get("capsman_device_id")
        fresh = portview.recent_clients(tx, device_id)
        from . import manual

        lost = manual.lost(tx, device_id, d["managed_at"])
        active = tx.fetchone(
            """SELECT id, module, status FROM config_plan WHERE device_id = %(d)s AND module IN ('takeover', 'switch')
               AND status IN ('draft', 'queued', 'confirming') ORDER BY id DESC LIMIT 1""", {"d": str(device_id)})
    out: dict[str, Any] = {
        "managed": d["managed_at"] is not None, "managed_at": d["managed_at"], "state": d["state"],
        "has_intent": model is not None, "device_intent": dev_intent, "active_plan": active,
        "ports": [{"name": p["name"], "port": p["port"]} for p in switchcfg.physical_ports(inv)],
    }
    if model is None:
        out["blockers"] = ["lokalita nemá záměr – nejdřív nadefinuj sítě (Lokalita → Sítě → Záměr)"]
        return out
    cls = switchcfg.classify(inv, model["role"])
    blockers = list(model["blockers"])
    if d["managed_at"] is None and switchcfg.space_blocker(inv):
        blockers.append(switchcfg.space_blocker(inv))
    if not inv:
        blockers.insert(0, "inventura zařízení zatím neproběhla")
    elif not d["fresh"]:
        blockers.insert(0, "inventura je starší než 15 minut – počkej na novou")
    if d["state"] != "adopted":
        blockers.insert(0, "zařízení není online")
    from .wificfg import supports_wifi

    out.update(model=model, classification=cls, blockers=blockers, warnings=model["warnings"],
               wifi=supports_wifi(inv), capsman=cap_host, capsman_here=cap_id == str(device_id),
               site_id=str(d["site_id"]) if d["site_id"] else None)
    if d["managed_at"] is not None and d["role"] == "gateway" and not model["gw"]["wan"].get("configured"):
        out["blockers"] = ["brána běží na výchozí konfiguraci (WAN/LAN) – ulož její nastavení (WAN, DHCP) "
                           "a controller ji začne řídit podle sítí lokality"]
        return out
    out["as_is"] = [{"port": k, **v} for k, v in sorted(switchcfg.ports_as_is(inv, site_intent, model).items(),
                                                        key=lambda kv: switchcfg._nat_key(kv[0]))]
    out["bonds_as_is"] = [{"name": k, "ports": v["bond"]["ports"], "now": v["now"]}
                          for k, v in sorted(switchcfg.bonds_as_is(inv, site_intent, model).items())]
    if lost:
        # manual changes the clean configuration (takeover, rebuild) will not contain – to put back by hand
        out["manual_lost"] = lost
    if d["managed_at"] is not None:
        r = switchcfg.reconcile(inv, model, fresh)
        out["reconcile"] = {"changes": r["changes"], "additive": r["additive"], "danger": r["danger"]}
    return out


def create_takeover_plan(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, device_id: Any,
                         confirm_custom: bool = False, user_id: Any = None, ip: str | None = None,
                         confirm_ports: bool = False) -> dict:
    """Plan of a takeover = a clean configuration from the intent (backup, reset, bootstrap). Ports that carry something
    else today (switchcfg.ports_as_is) are not taken by themselves: the operator takes them into the device intent
    first, or confirms (`confirm_ports`) that they change."""
    from .netsvc import device_view

    ctl = device_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        d = _device(tx, device_id)
        if d["managed_at"] is not None:
            raise ServiceError("zařízení už je řízené – změny dělej sladěním se záměrem")
        if d["state"] != "adopted":
            raise ServiceError("zařízení není online")
        inv = inventory.load(tx, device_id)
        if not inv or not d["fresh"]:
            raise ServiceError("inventura chybí nebo je starší než 15 minut – počkej na novou")
        model, _di = _model(tx, d, inv, ctl=ctl)
        if model is None:
            raise ServiceError("lokalita nemá záměr – nejdřív nadefinuj sítě")
        if model["blockers"]:
            raise ServiceError("převzetí nelze: " + "; ".join(model["blockers"]))
        if switchcfg.space_blocker(inv):
            raise ServiceError("převzetí nelze: " + switchcfg.space_blocker(inv))
        differ = switchcfg.ports_as_is(inv, load_intent(tx, d["site_id"]) or {}, model)
        if differ and not confirm_ports:
            raise ServiceError(f"porty {', '.join(sorted(differ, key=switchcfg._nat_key))} dnes nesou něco jiného, než "
                               "jim dá čistá konfigurace – převezmi je do záměru, nebo potvrď, že se změní")
        cls = switchcfg.classify(inv, model["role"])
        if cls["class"] == "custom" and not confirm_custom:
            raise ServiceError("zařízení má vlastní konfiguraci (" + ", ".join(cls["custom"]) +
                               ") – převzetí ji smaže; potvrď to výslovně")
        if tx.fetchone("""SELECT 1 FROM config_plan WHERE device_id = %(d)s AND module = 'takeover'
                          AND status IN ('queued', 'confirming')""", {"d": str(device_id)}):
            raise ServiceError("převzetí tohoto zařízení už probíhá")
        tx.execute("""UPDATE config_plan SET status = 'superseded' WHERE device_id = %(d)s
                      AND module = 'takeover' AND status = 'draft'""", {"d": str(device_id)})
        put_secret(tx, box, tenant_id, device_id, "takeover_backup", random_password())
        preview_script = _bootstrap(settings, model, "<sstp>", "<api>", "<klic>", PLACEHOLDER, 0, preview=True)
        if model.get("gw"):
            w = model["gw"]["wan"]
            if w["mode"] == "pppoe" and get_secret(tx, box, device_id, "wan_password") is None:
                raise ServiceError("brána: chybí heslo PPPoE (Nastavení brány)")
            # write the WAN port into the gateway settings – after the takeover it is no longer derived from today's default route
            cur_gw = load_gateway(tx, d["site_id"], device_id) or {"wan": {"mode": "dhcp", "vlan": None}, "dhcp": {}}
            _save_gateway(tx, tenant_id, d["site_id"],
                          {**cur_gw, "device_id": str(device_id), "wan": {**cur_gw["wan"], "port": w["port"]}}, user_id)
        summary = (f"Převzetí brány do řízení ({cls['class']}): WAN {model['gw']['wan']['port']} "
                   f"({model['gw']['wan']['mode']}), {len(model['gw']['nets'])} sítí s DHCP/směrováním, "
                   f"zóny {', '.join(model['gw']['zones'])}" if model.get("gw") else
                   f"Převzetí do řízení ({cls['class']}): {len(model['vlans'])} sítí, "
                   f"uplink {model['uplink']}, trunky {sum(1 for p in model['ports'] if p['mode'] == 'trunk')}, "
                   f"přístupové {sum(1 for p in model['ports'] if p['mode'] == 'access')}")
        row = tx.fetchone(
            """INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, revert_script,
                                        confirm_minutes, basis_sha, created_by)
               VALUES (%(t)s, %(d)s, 'takeover', %(sum)s, %(chg)s, %(sc)s, %(rv)s, %(cm)s, %(b)s, %(u)s) RETURNING id""",
            {"t": str(tenant_id), "d": str(device_id), "sum": summary,
             "chg": {"model": model, "class": cls["class"], "removed": cls["removed"], "warnings": model["warnings"],
                     "fp_before": d["api_cert_fingerprint"]},
             "sc": preview_script, "rv": "zaloha .backup pred resetem (system backup load)",
             "cm": switchcfg.TAKEOVER_CONFIRM_MINUTES, "b": inventory.basis_sha(inv, BASIS_SECTIONS), "u": _s(user_id)})
        audit(tx, "plan.create", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
              after={"plan_id": row["id"], "module": "takeover", "class": cls["class"], "summary": summary}, ip=ip)
    return {"plan_id": row["id"], "summary": summary, "warnings": model["warnings"], "removed": cls["removed"]}


# --- delivery to the device ----------------------------------------------------------------------------------

def _urls(settings: Settings, command_id: int) -> dict:
    base = f"https://{settings.web.checkin_host}"
    return {"checkin": f"{base}/api/checkin", "ack": f"{base}/api/checkin/ack?id={command_id}",
            "bootstrap": f"{base}/api/checkin/bootstrap?id={command_id}"}


def _bootstrap(settings: Settings, model: dict, sstp_pw: str, api_pw: str, key: str, backup_pw: str,
               command_id: int, *, serial: str = "SERIAL", preview: bool = False, secrets: dict | None = None) -> str:
    from .services import mgmt_params

    opts = routeros.fetch_opts(settings)
    adopt = routeros.provision_body(mgmt_params(settings, serial, None, sstp_pw, api_pw), opts)
    u = _urls(settings, command_id)
    # after a reset the device does not have the controller CA (local mode) – install it before the check-in
    install = routeros.trust_ca_body(opts) + routeros.checkin_install(u["checkin"], key, opts)
    if preview:
        # in the preview (DB, UI) without secrets and without long embedded scripts
        adopt = "# sprava controllerem: SSTP tunel, ucet mtc-ctl, certifikat REST, firewall mtc (jako pri adopci)"
        install = "# skript a scheduler mtc-checkin (jako pri adopci)"
    return switchcfg.bootstrap(model, adopt, install, reverted_url=u["ack"] + "&status=reverted",
                               auth_header="Authorization: Bearer " + key, check_certificate=opts.check_certificate,
                               backup_password=backup_pw, secrets=secrets)


def render_takeover(tx: Tx, settings: Settings, box: SecretBox, cmd: dict, dev: dict, ack_url: str, key: str) -> str:
    """Command before the reset: backup + download the bootstrap; the reset only after ack (tail)."""
    opts = routeros.fetch_opts(settings)
    u = _urls(settings, cmd["id"])
    body = switchcfg.takeover_body(u["bootstrap"], "Authorization: Bearer " + key, opts.check_certificate,
                                   get_secret(tx, box, dev["id"], "takeover_backup") or "")
    return routeros.wrap_command(ack_url, key, body, opts, tail=switchcfg.TAKEOVER_TAIL)


def bootstrap_script(db: Database, settings: Settings, box: SecretBox, device_ref: dict, command_id: int,
                     ip: str | None = None) -> str:
    """Bootstrap for a device that is just carrying out an approved takeover (command in the sent state)."""
    with tenant_scope(db, device_ref["tenant_id"]) as tx:
        row = tx.fetchone(
            """SELECT c.id, p.changes, d.serial FROM device_command c
               JOIN config_plan p ON p.id = c.plan_id JOIN device d ON d.id = c.device_id
               WHERE c.id = %(c)s AND c.device_id = %(d)s AND c.kind = 'apply_plan' AND c.status = 'sent'
                 AND p.module = 'takeover' AND p.status = 'queued'""",
            {"c": command_id, "d": str(device_ref["id"])})
        if not row:
            raise NotFound("žádné probíhající převzetí")
        did = device_ref["id"]
        script = _bootstrap(settings, row["changes"]["model"], get_secret(tx, box, did, "sstp_password") or "",
                            get_secret(tx, box, did, "api_password") or "", get_secret(tx, box, did, "checkin_key") or "",
                            get_secret(tx, box, did, "takeover_backup") or "", command_id, serial=row["serial"],
                            secrets={"wan_password": get_secret(tx, box, did, "wan_password")}
                            if row["changes"]["model"].get("gw") else None)
        audit(tx, "device.bootstrap_fetch", tenant_id=device_ref["tenant_id"], target=f"device:{did}",
              after={"command_id": command_id}, ip=ip)
    return script


def takeover_active(tx: Tx, device_id: Any) -> bool:
    return tx.fetchone("""SELECT 1 FROM config_plan WHERE device_id = %(d)s AND module = 'takeover'
                          AND status IN ('queued', 'confirming')""", {"d": str(device_id)}) is not None


def finished(tx: Tx, tenant_id: Any, plan_id: int, ok: bool) -> None:
    """Result of the takeover confirmation: ok → the device is managed; otherwise revert (backup)."""
    p = tx.fetchone("SELECT device_id, changes FROM config_plan WHERE id = %(i)s", {"i": plan_id})
    if not p:
        return
    did = p["device_id"]
    if ok:
        role = ((p["changes"] or {}).get("model") or {}).get("role") or "switch"
        tx.execute("UPDATE device SET managed_at = now(), role = %(r)s, inventory_at = NULL WHERE id = %(d)s",
                   {"d": str(did), "r": role if role in ("switch", "ap", "gateway") else "switch"})
        audit(tx, "device.takeover_done", tenant_id=tenant_id, target=f"device:{did}", after={"plan_id": plan_id})
    else:
        tx.execute("""UPDATE config_plan SET status = 'rolled_back', finished_at = now()
                      WHERE id = %(i)s AND status IN ('confirming', 'queued')""", {"i": plan_id})
        rolled_back(tx, tenant_id, plan_id)


def rolled_back(tx: Tx, tenant_id: Any, plan_id: int) -> None:
    """The device is back in its original configuration (backup) – with the original REST certificate too."""
    p = tx.fetchone("SELECT device_id, changes FROM config_plan WHERE id = %(i)s AND module = 'takeover'", {"i": plan_id})
    if not p:
        return
    fp = (p["changes"] or {}).get("fp_before")
    if fp:
        tx.execute("UPDATE device SET api_cert_fingerprint = %(f)s, inventory_at = NULL WHERE id = %(d)s",
                   {"f": fp, "d": str(p["device_id"])})
    audit(tx, "device.takeover_rolled_back", tenant_id=tenant_id, target=f"device:{p['device_id']}",
          after={"plan_id": plan_id})


# --- reconciling managed devices ------------------------------------------------------------------------------

def reconcile_changes(db: Database, settings: Settings, tenant_id: Any, site_id: Any, only: set[str] | None = None,
                      gateway_only: bool = False) -> dict[str, list[str]]:
    """What a reconcile of the site's managed devices would change right now ({device_id: changes}) – without plans.
    Taken BEFORE saving a change: a device that already differs from the intent (manual edits on the device, a newer
    controller version with another model) must not get those differences deployed silently with the saved change."""
    from .netsvc import device_view

    out: dict[str, list[str]] = {}
    ctl = device_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        if not load_intent(tx, site_id):
            return out
        for d in _site_devices(tx, site_id):
            did = str(d["id"])
            if d["managed_at"] is None or (only is not None and did not in only) or (gateway_only and d["role"] != "gateway"):
                continue
            if d["role"] == "gateway" and not load_gateway(tx, site_id, did):
                continue
            # our own plan in flight or applied after the last inventory: the inventory does not show it yet – that is
            # not a difference made outside the controller
            if tx.fetchone("""SELECT 1 FROM config_plan p JOIN device x ON x.id = p.device_id
                              WHERE p.device_id = %(d)s AND (p.status IN ('queued', 'confirming')
                                    OR (p.status = 'applied' AND (x.inventory_at IS NULL OR p.finished_at > x.inventory_at)))
                              LIMIT 1""", {"d": did}):
                continue
            inv = inventory.load(tx, did)
            if not inv:
                continue
            model, _di = _model(tx, _device(tx, did), inv, ctl=ctl)
            if model["blockers"]:
                continue
            out[did] = switchcfg.reconcile(inv, model)["changes"]
    return out


def generate_switch_plans(db: Database, settings: Settings, tenant_id: Any, site_id: Any, user_id: Any = None,
                          ip: str | None = None, auto: bool = True, only: set[str] | None = None) -> list[dict]:
    """Reconcile plans for the site's managed devices (`only` = only these devices). With auto_trunk in the intent, plans
    that only add tagged VLANs are approved right away (they cannot interrupt traffic)."""
    from .plans import CONFIRM_MINUTES, approve_plan

    from .netsvc import device_view

    out: list[dict] = []
    auto_ids: list[int] = []
    ctl = device_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        site_intent = load_intent(tx, site_id)
        if not site_intent:
            raise ServiceError("lokalita nemá záměr")
        for d in _site_devices(tx, site_id):
            if d["managed_at"] is None or (only is not None and str(d["id"]) not in only):
                continue
            did = str(d["id"])
            item = {"device_id": did, "device": d["identity"] or d["serial"]}
            if d["role"] == "gateway" and not load_gateway(tx, site_id, did):
                out.append(item | {"result": "skipped", "reason": "brána nemá uložené nastavení (WAN, DHCP)"})
                continue
            dd = _device(tx, did)
            inv = inventory.load(tx, did)
            if not inv:
                out.append(item | {"result": "skipped", "reason": "inventura zatím neproběhla"})
                continue
            model, _di = _model(tx, dd, inv, ctl=ctl)
            if model["blockers"]:
                out.append(item | {"result": "blocked", "reason": "; ".join(model["blockers"])})
                continue
            r = switchcfg.reconcile(inv, model, portview.recent_clients(tx, did))
            tx.execute("""UPDATE config_plan SET status = 'superseded' WHERE device_id = %(d)s
                          AND module = 'switch' AND status = 'draft'""", {"d": did})
            if not r["changes"]:
                out.append(item | {"result": "ok"})
                continue
            row = tx.fetchone(
                """INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, revert_script,
                                            confirm_minutes, basis_sha, created_by)
                   VALUES (%(t)s, %(d)s, 'switch', %(sum)s, %(chg)s, %(sc)s, %(rv)s, %(cm)s, %(b)s, %(u)s) RETURNING id""",
                {"t": str(tenant_id), "d": did, "sum": "Sladění se záměrem: " + r["summary"],
                 "chg": {"changes": r["changes"], "additive": r["additive"], "warnings": model["warnings"],
                         "danger": r["danger"]},
                 "sc": r["apply"], "rv": r["revert"], "cm": CONFIRM_MINUTES, "b": switchcfg.basis(inv),
                 "u": _s(user_id)})
            out.append(item | {"result": "plan", "plan_id": row["id"], "summary": r["summary"], "additive": r["additive"],
                               "changes": r["changes"], "danger": r["danger"], "mng_port": _di.get("mng_port")})
            if auto and r["additive"] and not r["danger"] and site_intent.get("auto_trunk", True):
                auto_ids.append(row["id"])
        audit(tx, "plan.generate", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"module": "switch", "plans": sum(1 for o in out if o["result"] == "plan"), "auto": len(auto_ids)},
              ip=ip)
    for pid in auto_ids:
        try:
            approve_plan(db, settings, tenant_id, pid, user_id, ip)
            next(o for o in out if o.get("plan_id") == pid)["result"] = "auto"
        except ServiceError as e:
            next(o for o in out if o.get("plan_id") == pid)["reason"] = str(e)
    return out



# --- Wi-Fi: SSIDs, AP groups, multiple passwords, CAPsMAN -------------------------------------------------------------

def _ssid_ctx(ssid_id: Any) -> bytes:
    return f"ssid:{ssid_id}".encode()


def _ppsk_ctx(ssid_id: Any) -> bytes:
    return f"ssid:{ssid_id}:ppsk".encode()


def _open(box: SecretBox, w: Any, c: Any, kv: int, ctx: bytes) -> bytes:
    from .security import SealedSecret

    return box.open(SealedSecret(bytes(w), bytes(c), kv), ctx)


def ppsk_load(tx: Tx, box: SecretBox, ssid_id: Any) -> list[dict]:
    """Multiple SSID passwords [{name, vlan_id, psk}] – decrypted, only for delivery and display with an audit."""
    import json as _json

    r = tx.fetchone("SELECT ppsk_wrapped_key, ppsk_ciphertext, ppsk_key_version FROM site_ssid WHERE id = %(i)s",
                    {"i": str(ssid_id)})
    if not r or r["ppsk_wrapped_key"] is None:
        return []
    return _json.loads(_open(box, r["ppsk_wrapped_key"], r["ppsk_ciphertext"], r["ppsk_key_version"],
                             _ppsk_ctx(ssid_id)).decode())


def list_ssids(tx: Tx, site_id: Any) -> list[dict]:
    """Site SSIDs without passwords (for multiple passwords only names and VLANs)."""
    return [dict(r, id=str(r["id"]), has_psk=True, groups=list(r["groups"] or []), ppsk=list(r["ppsk_meta"] or []))
            for r in tx.fetchall(
                """SELECT id, ssid, vlan_id, bands, isolation, ft, enabled, groups, ppsk_meta FROM site_ssid
                   WHERE site_id = %(s)s ORDER BY ssid""", {"s": str(site_id)})]


def ssid_vlans(tx: Tx, site_id: Any) -> set[int]:
    """VLANs used by Wi-Fi (the main SSID VLAN and the VLANs of multiple passwords)."""
    out = set()
    for s in list_ssids(tx, site_id):
        out.add(int(s["vlan_id"]))
        out |= {int(e["vlan_id"]) for e in s["ppsk"]}
    return out


def _radio_counts(ssids: list[dict], groups: list[str]) -> dict[tuple[str, str], int]:
    """Number of SSIDs on a radio by AP group and band (group None = APs without a group)."""
    out = {}
    for g in [None] + groups:
        for band in ("2.4", "5"):
            out[(g or "", band)] = sum(1 for s in ssids if s["enabled"] and band in s["bands"].split(",")
                                       and (not s.get("groups") or (g in s["groups"])))
    return out


def save_ssid(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, data: dict, ssid_id: Any = None,
              user_id: Any = None, ip: str | None = None) -> dict:
    import json as _json
    import uuid as _uuid

    with tenant_scope(db, tenant_id) as tx:
        cur = load_intent(tx, site_id)
        if not cur:
            raise ServiceError("lokalita nemá záměr – nejdřív nadefinuj sítě")
        group_ids = {g["id"] for g in (cur.get("wifi") or {}).get("groups") or []}
        old = None
        if ssid_id is not None:
            old = tx.fetchone("SELECT id, ssid FROM site_ssid WHERE id = %(i)s AND site_id = %(s)s",
                              {"i": str(ssid_id), "s": str(site_id)})
            if not old:
                raise NotFound("SSID neexistuje")
        try:
            v = intent.validate_ssid(data, {n["vlan_id"] for n in cur["networks"]}, need_psk=old is None,
                                     group_ids=group_ids)
        except intent.IntentError as e:
            raise ServiceError(str(e)) from e
        others = [r for r in list_ssids(tx, site_id) if not old or r["id"] != str(old["id"])]
        if v["ppsk"] is None and old:
            v["ppsk_keep"] = next((r["ppsk"] for r in list_ssids(tx, site_id) if r["id"] == str(old["id"])), [])
        if any(r["ssid"] == v["ssid"] for r in others):
            raise ServiceError(f"SSID {v['ssid']} už na lokalitě je")
        if len(others) + 1 > intent.MAX_SSIDS:
            raise ServiceError(f"nejvýš {intent.MAX_SSIDS} SSID na lokalitě")
        warnings = []
        counts = _radio_counts(others + [v | {"enabled": v["enabled"]}], sorted(group_ids))
        names = {g["id"]: g["name"] for g in (cur.get("wifi") or {}).get("groups") or []}
        for (g, band), n in sorted(counts.items()):
            where = f"skupina {names.get(g, g)}" if g else "AP bez skupiny"
            if n > intent.HARD_SSIDS_PER_RADIO:
                raise ServiceError(f"{where}: v pásmu {band} GHz by bylo {n} SSID – nejvýš {intent.HARD_SSIDS_PER_RADIO}")
            if n > intent.MAX_SSIDS_PER_BAND:
                warnings.append(f"{where}: {n} SSID v pásmu {band} GHz – nad {intent.MAX_SSIDS_PER_BAND} klesá propustnost")
        sid = str(old["id"]) if old else str(_uuid.uuid4())
        # multiple passwords: an empty item password = keep the stored one (by name)
        ppsk_blob = None
        if v["ppsk"] is not None:
            prev = {e["name"].lower(): e for e in (ppsk_load(tx, box, sid) if old else [])}
            merged = []
            for e in v["ppsk"]:
                pk = e["psk"] or (prev.get(e["name"].lower()) or {}).get("psk")
                if not pk:
                    raise ServiceError(f"SSID {v['ssid']}: zadej heslo pro {e['name']}")
                merged.append({"name": e["name"], "vlan_id": e["vlan_id"], "psk": pk})
            main = v["psk"] or (ssid_psk(tx, box, sid.replace("-", "")) if old else None)
            if len({e["psk"] for e in merged} | {main}) != len(merged) + 1:
                raise ServiceError(f"SSID {v['ssid']}: dvě stejná hesla – klient by nešel přiřadit do VLAN")
            ppsk_blob = merged
        params = {"i": sid, "t": str(tenant_id), "s": str(site_id), "ssid": v["ssid"], "v": v["vlan_id"],
                  "b": v["bands"], "iso": v["isolation"], "ft": v["ft"], "en": v["enabled"], "u": _s(user_id),
                  "g": v["groups"]}
        if v["psk"] is not None:
            sealed = box.seal(v["psk"].encode(), _ssid_ctx(sid))
            params.update(w=sealed.wrapped_key, c=sealed.ciphertext, kv=sealed.key_version)
        sets = ""
        if ppsk_blob is not None:
            meta = [{"name": e["name"], "vlan_id": e["vlan_id"]} for e in ppsk_blob]
            if ppsk_blob:
                sp = box.seal(_json.dumps(ppsk_blob).encode(), _ppsk_ctx(sid))
                params.update(pw=sp.wrapped_key, pc=sp.ciphertext, pkv=sp.key_version, pm=meta)
            else:
                params.update(pw=None, pc=None, pkv=None, pm=[])
            sets = ", ppsk_wrapped_key = %(pw)s, ppsk_ciphertext = %(pc)s, ppsk_key_version = %(pkv)s, ppsk_meta = %(pm)s"
        if old:
            tx.execute(
                """UPDATE site_ssid SET ssid = %(ssid)s, vlan_id = %(v)s, bands = %(b)s, isolation = %(iso)s, ft = %(ft)s,
                       enabled = %(en)s, groups = %(g)s, updated_by = %(u)s, updated_at = now()""" +
                (", psk_wrapped_key = %(w)s, psk_ciphertext = %(c)s, psk_key_version = %(kv)s" if v["psk"] is not None else "") +
                sets + " WHERE id = %(i)s", params)
        else:
            tx.execute(
                """INSERT INTO site_ssid (id, tenant_id, site_id, ssid, vlan_id, bands, isolation, ft, enabled, groups,
                                          psk_wrapped_key, psk_ciphertext, psk_key_version, updated_by)
                   VALUES (%(i)s, %(t)s, %(s)s, %(ssid)s, %(v)s, %(b)s, %(iso)s, %(ft)s, %(en)s, %(g)s, %(w)s, %(c)s,
                           %(kv)s, %(u)s)""", params)
            if sets:
                tx.execute("UPDATE site_ssid SET " + sets[2:] + " WHERE id = %(i)s", params)
        after = {k: v[k] for k in ("ssid", "vlan_id", "bands", "isolation", "ft", "enabled", "groups")}
        audit(tx, "site.ssid", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"ssid": old["ssid"]} if old else None,
              after=after | {"id": sid, "psk_changed": v["psk"] is not None,
                             "ppsk": None if ppsk_blob is None else [{"name": e["name"], "vlan_id": e["vlan_id"]} for e in ppsk_blob]},
              ip=ip)
    ppsk_out = (v.get("ppsk_keep") or []) if ppsk_blob is None else [{"name": e["name"], "vlan_id": e["vlan_id"]} for e in ppsk_blob]
    return after | {"id": sid, "has_psk": True, "warnings": warnings, "ppsk": ppsk_out}


def delete_ssid(db: Database, tenant_id: Any, site_id: Any, ssid_id: Any, user_id: Any = None, ip: str | None = None) -> None:
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("DELETE FROM site_ssid WHERE id = %(i)s AND site_id = %(s)s RETURNING ssid",
                        {"i": str(ssid_id), "s": str(site_id)})
        if not r:
            raise NotFound("SSID neexistuje")
        audit(tx, "site.ssid_delete", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"ssid": r["ssid"], "id": str(ssid_id)}, ip=ip)


def reveal_ppsk(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, ssid_id: Any, user_id: Any = None,
                ip: str | None = None) -> list[dict]:
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site_ssid WHERE id = %(i)s AND site_id = %(s)s",
                           {"i": str(ssid_id), "s": str(site_id)}):
            raise NotFound("SSID neexistuje")
        out = ppsk_load(tx, box, ssid_id)
        audit(tx, "site.ssid_ppsk_reveal", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"id": str(ssid_id), "count": len(out)}, ip=ip)
    return out


def _sid_from_hex(ssid_hex: str) -> str | None:
    import uuid as _uuid

    try:
        return str(_uuid.UUID(hex=ssid_hex))
    except ValueError:
        return None


def ssid_psk(tx: Tx, box: SecretBox, ssid_hex: str) -> str | None:
    """SSID password by id without dashes (token in the plan) – only within the tenant (RLS)."""
    sid = _sid_from_hex(ssid_hex)
    if not sid:
        return None
    r = tx.fetchone("SELECT psk_wrapped_key, psk_ciphertext, psk_key_version FROM site_ssid WHERE id = %(i)s", {"i": sid})
    if not r:
        return None
    return _open(box, r["psk_wrapped_key"], r["psk_ciphertext"], r["psk_key_version"], _ssid_ctx(sid)).decode()


def ssid_ppsk(tx: Tx, box: SecretBox, ssid_hex: str, idx: int) -> str | None:
    sid = _sid_from_hex(ssid_hex)
    entries = ppsk_load(tx, box, sid) if sid else []
    return entries[idx]["psk"] if 0 <= idx < len(entries) else None


def set_ap_group(db: Database, tenant_id: Any, site_id: Any, device_ids: list[str], group: str | None,
                 user_id: Any = None, ip: str | None = None) -> dict:
    """Moves an AP into a group (None = without a group). Takes effect on the AP with the next Wi-Fi deployment."""
    if not isinstance(device_ids, list) or not 1 <= len(device_ids) <= 500:
        raise ServiceError("vyber zařízení")
    with tenant_scope(db, tenant_id) as tx:
        cur = load_intent(tx, site_id) or {}
        groups = {g["id"]: g["name"] for g in (cur.get("wifi") or {}).get("groups") or []}
        if group is not None and group not in groups:
            raise ServiceError("skupina AP neexistuje")
        n = 0
        for did in device_ids:
            if not tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s AND site_id = %(s)s AND state <> 'removed'",
                               {"d": str(did), "s": str(site_id)}):
                raise NotFound("zařízení není na této lokalitě")
            tx.execute(
                """INSERT INTO device_intent (tenant_id, device_id, ap_group, updated_by) VALUES (%(t)s, %(d)s, %(g)s, %(u)s)
                   ON CONFLICT (device_id) DO UPDATE SET ap_group = EXCLUDED.ap_group, updated_by = EXCLUDED.updated_by,
                       updated_at = now()""", {"t": str(tenant_id), "d": str(did), "g": group, "u": _s(user_id)})
            n += 1
        audit(tx, "device.ap_group", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"devices": [str(d) for d in device_ids], "group": group, "name": groups.get(group)}, ip=ip)
    return {"moved": n, "group": group}


def _aps(tx: Tx, site_id: Any) -> list[dict]:
    """The site's managed APs with their group."""
    rows = [d for d in _site_devices(tx, site_id) if d["managed_at"] is not None and d["role"] == "ap"]
    for d in rows:
        di = tx.fetchone("SELECT ap_group FROM device_intent WHERE device_id = %(d)s", {"d": str(d["id"])})
        d["group"] = (di or {}).get("ap_group")
    return rows


def wifi_preview(tx: Tx, site_id: Any) -> dict:
    """What would be deployed to CAPsMAN: host, AP radios (group, chip), channel plan, script (with tokens)."""
    from . import packages, wificfg

    cur = load_intent(tx, site_id)
    if not cur:
        raise ServiceError("lokalita nemá záměr")
    pol = cur.get("wifi") or intent.validate_wifi({})
    host = pol.get("capsman_device_id")
    if not host:
        raise ServiceError("v záměru lokality není vybrané zařízení s CAPsMANem")
    hd = tx.fetchone("""SELECT id, identity, serial, managed_at, state FROM device WHERE id = %(d)s AND site_id = %(s)s""",
                     {"d": host, "s": str(site_id)})
    if not hd or hd["managed_at"] is None:
        raise ServiceError("zařízení s CAPsMANem není řízené")
    aps = _aps(tx, site_id)
    invs = {str(d["id"]): inventory.load(tx, d["id"]) for d in aps}
    from . import ptmp

    radios = wificfg.site_radios(aps, invs, ptmp.backbone(tx, site_id))
    for r in radios:
        d = next(a for a in aps if str(a["id"]) == r["device_id"])
        r["group"] = d["group"]
        r["chip"] = packages.chip(invs[r["device_id"]])
    host_inv = inventory.load(tx, host)
    ssids = list_ssids(tx, site_id)
    from . import rfopt

    rf = rfopt.get_pins(tx, site_id)
    m = wificfg.manager(ssids, radios, pol, host_has_radios=bool(wificfg.radios(host_inv)), rf=rf)
    return {"host": dict(hd, id=str(hd["id"])), "aps": [str(d["id"]) for d in aps], "host_inv": host_inv,
            "groups": pol.get("groups") or [], "optimized_at": (rf or {}).get("at"), **m}


def create_wifi_plan(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, user_id: Any = None,
                     ip: str | None = None) -> dict:
    """The 'capsman' plan for the device with CAPsMAN. No revert: Wi-Fi cannot interrupt management (APs are wired)."""
    from . import wificfg

    with tenant_scope(db, tenant_id) as tx:
        w = wifi_preview(tx, site_id)
        if w["blockers"]:
            raise ServiceError("Wi-Fi nelze nasadit: " + "; ".join(w["blockers"]))
        hid = w["host"]["id"]
        tx.execute("""UPDATE config_plan SET status = 'superseded' WHERE device_id = %(d)s
                      AND module = 'capsman' AND status = 'draft'""", {"d": hid})
        row = tx.fetchone(
            """INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, basis_sha, created_by)
               VALUES (%(t)s, %(d)s, 'capsman', %(sum)s, %(chg)s, %(sc)s, %(b)s, %(u)s) RETURNING id""",
            {"t": str(tenant_id), "d": hid, "sum": w["summary"],
             "chg": {"radios": w["radios"], "notes": w["notes"], "aps": w["aps"], "config_map": w["config_map"]},
             "sc": w["script"], "b": wificfg.basis(w["host_inv"]), "u": _s(user_id)})
        audit(tx, "plan.create", tenant_id=tenant_id, user_id=user_id, target=f"device:{hid}",
              after={"plan_id": row["id"], "module": "capsman", "summary": w["summary"]}, ip=ip)
    return {"plan_id": row["id"], "summary": w["summary"], "radios": w["radios"], "notes": w["notes"]}


# --- radio VLANs on APs (script mtc-wifi-vlan, table MAC → VLAN) ------------------------------------------

def wifi_tables(tx: Tx, site_id: Any) -> list[dict]:
    """For each managed AP: the required MAC → VLAN table and the fingerprint of the installed one."""
    from . import wificfg

    cur = load_intent(tx, site_id) or {}
    host = ((cur.get("wifi") or {}).get("capsman_device_id"))
    if not host:
        return []
    last = tx.fetchone("""SELECT changes FROM config_plan WHERE device_id = %(d)s AND module = 'capsman'
                          AND status = 'applied' ORDER BY id DESC LIMIT 1""", {"d": host})
    config_map = ((last or {}).get("changes") or {}).get("config_map") or {}
    if not config_map:
        return []
    host_inv = inventory.load(tx, host, ["wifi"])
    ssids = {s["id"]: s for s in list_ssids(tx, site_id)}
    out = []
    for d in _aps(tx, site_id):
        inv = inventory.load(tx, d["id"], ["wifi", "scripts"])
        table = wificfg.cap_table(host_inv, inv, config_map, ssids)
        out.append({"device_id": str(d["id"]), "device": d["identity"] or d["serial"], "table": table,
                    "sha": wificfg.table_sha(table), "installed": wificfg.installed_table_sha(inv),
                    "basis": wificfg.table_basis(inv)})
    return out


def sync_wifi_tables(db: Database, settings: Settings, tenant_id: Any, site_id: Any) -> int:
    """Where the table on an AP differs from the required one, creates and immediately approves a 'wifitable' plan
    (only radio ports in the bridge – it cannot interrupt management). Returns the number of plans."""
    from . import wificfg
    from .plans import approve_plan

    ids = []
    with tenant_scope(db, tenant_id) as tx:
        for t in wifi_tables(tx, site_id):
            # an empty table and nothing installed = an AP without Wi-Fi from us; otherwise reconcile (clean up too)
            if t["sha"] == t["installed"] or (not t["table"] and t["installed"] is None):
                continue
            # a plan in progress, or the same table just deployed (the inventory does not see it yet)
            if tx.fetchone("""SELECT 1 FROM config_plan WHERE device_id = %(d)s AND module = 'wifitable'
                              AND (status IN ('draft', 'queued')
                                   OR (status = 'applied' AND changes->>'sha' = %(sha)s
                                       AND created_at > now() - make_interval(mins => 15)))""",
                           {"d": t["device_id"], "sha": t["sha"]}):
                continue
            row = tx.fetchone(
                """INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, basis_sha)
                   VALUES (%(t)s, %(d)s, 'wifitable', %(sum)s, %(chg)s, %(sc)s, %(b)s) RETURNING id""",
                {"t": str(tenant_id), "d": t["device_id"],
                 "sum": f"Wi-Fi VLAN na AP: {len(t['table'])} rozhraní",
                 "chg": {"table": t["table"], "sha": t["sha"]}, "sc": wificfg.cap_vlan_body(t["table"]),
                 "b": t["basis"]})
            ids.append(row["id"])
    for pid in ids:
        try:
            approve_plan(db, settings, tenant_id, pid, None)
        except ServiceError as e:
            log_warn(f"wifitable plan {pid}: {e}")
    return len(ids)


def sync_all_wifi_tables(db: Database, settings: Settings) -> int:
    """Worker: sites with CAPsMAN (the list of sites via the operator, data only within the tenant scope)."""
    from .db import operator_scope

    with operator_scope(db) as tx:
        sites = tx.fetchall("""SELECT tenant_id, site_id FROM site_policy WHERE module = 'intent'
                               AND data->'wifi'->>'capsman_device_id' IS NOT NULL""", {})
    return sum(sync_wifi_tables(db, settings, s["tenant_id"], s["site_id"]) for s in sites)


def log_warn(text: str) -> None:
    import logging

    logging.getLogger("mtc.takeover").warning(text)
