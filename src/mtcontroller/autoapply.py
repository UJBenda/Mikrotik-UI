"""Save = deploy (like UniFi): changes of the site intent are sent to managed devices at once.

After saving networks, Wi-Fi, AP groups, device exceptions or a port of a managed switch the difference is computed
(switchcfg.reconcile, CAPsMAN), the plan is approved right away under the user's name and the device is woken up
(kick). Plans stay as a journal and commit-confirm with automatic revert still applies – nothing changes on the
device differently than before, just without a manual "Approve".

The plan stays for approval when:
- it has dangerous steps (danger.py: the uplink, the management network, a port with a switch behind it, LACP, a
  network with clients) – result `draft` with `danger`; a person confirms it in the preview,
- the user has no right to approve (technician) – result `draft`,
- the module is in `security.four_eyes_modules` – another admin must approve,
- the device already differed from the intent before the change (`drift`, taken by `drift()` before saving): the
  plan would also deploy those differences (manual edits on the device, a model of a newer controller version) – they
  may cut off traffic the safeguard does not see (it only checks that the controller reaches the device), so a person
  must review the plan (result `draft`, the differences in `drift`).
Monitored (not managed) devices are never changed.
"""

from __future__ import annotations

from typing import Any

from . import danger, intent, inventory, portcfg, switchcfg, takeover
from .config import Settings
from .db import Database, tenant_scope
from .plans import approve_plan
from .security import SecretBox
from .services import ServiceError, audit, kick

VLAN_KEYS = ("pvid", "tagged", "disabled")


def _approve(db: Database, settings: Settings, tenant_id: Any, item: dict, can_approve: bool,
             user_id: Any, ip: str | None) -> None:
    if not can_approve:
        item.update(result="draft", reason="schválí správce tenanta (Aktivita → Změny)")
        return
    try:
        item["command_id"] = approve_plan(db, settings, tenant_id, item["plan_id"], user_id, ip)
        item["result"] = "applying"
    except ServiceError as e:
        item.update(result="draft", reason=str(e))


def _wifi(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, site_id: Any, can_approve: bool,
          user_id: Any, ip: str | None) -> dict | None:
    """Site CAPsMAN: a new plan only when the script differs from the last deployed one."""
    with tenant_scope(db, tenant_id) as tx:
        cur = takeover.load_intent(tx, site_id) or {}
        host = (cur.get("wifi") or {}).get("capsman_device_id")
        if not host:
            return None
        last = tx.fetchone("""SELECT script FROM config_plan WHERE device_id = %(d)s AND module = 'capsman'
                              AND status IN ('queued', 'confirming', 'applied') ORDER BY id DESC LIMIT 1""", {"d": host})
        if not last and not takeover.list_ssids(tx, site_id):
            return None  # no Wi-Fi on the site yet
        try:
            w = takeover.wifi_preview(tx, site_id)
        except ServiceError as e:
            return {"device_id": host, "result": "blocked", "reason": str(e)}
        name = w["host"]["identity"] or w["host"]["serial"]
        if w["blockers"]:
            return {"device_id": host, "device": name, "result": "blocked", "reason": "; ".join(w["blockers"])}
        if last and last["script"] == w["script"]:
            return {"device_id": host, "device": name, "result": "ok"}
    try:
        res = takeover.create_wifi_plan(db, box, tenant_id, site_id, user_id, ip)
    except ServiceError as e:
        return {"device_id": host, "device": name, "result": "blocked", "reason": str(e)}
    item = {"device_id": host, "device": name, "result": "plan", "plan_id": res["plan_id"], "summary": res["summary"]}
    _approve(db, settings, tenant_id, item, can_approve, user_id, ip)
    return item


def drift(db: Database, settings: Settings, tenant_id: Any, site_id: Any, only: set[str] | None = None,
          gateway_only: bool = False) -> dict[str, list[str]]:
    """Differences of the managed devices from the intent BEFORE a change is saved (see `site(drift=…)`)."""
    try:
        return takeover.reconcile_changes(db, settings, tenant_id, site_id, only, gateway_only)
    except ServiceError:
        return {}


def _held(item: dict, before: list[str]) -> None:
    shown = "; ".join(before[:3]) + (f" (+{len(before) - 3})" if len(before) > 3 else "")
    item.update(result="draft", drift=before,
                reason=f"zařízení se už předtím lišilo od záměru ({shown}) – plán by nasadil i to; "
                       "zkontroluj ho v Aktivita → Změny a schval ručně")


def site(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, site_id: Any, user_id: Any = None,
         ip: str | None = None, *, can_approve: bool = True, switches: bool = True, wifi: bool = True,
         only: set[str] | None = None, drift: dict[str, list[str]] | None = None) -> dict:
    """Reconciles the site's managed devices with the intent and deploys at once. Returns an overview for the UI:
    {"devices": [{device_id, device, result: ok|applying|draft|blocked|skipped, …}], "wifi": {…} | None}."""
    out: dict[str, Any] = {"devices": [], "wifi": None}
    with tenant_scope(db, tenant_id) as tx:
        if not takeover.load_intent(tx, site_id):
            return out
    if switches:
        res = takeover.generate_switch_plans(db, settings, tenant_id, site_id, user_id, ip, auto=False, only=only)
        for item in res:
            if item["result"] != "plan":
                continue
            if drift and drift.get(item["device_id"]):
                _held(item, drift[item["device_id"]])
                continue
            if item.get("danger"):
                # never by itself: the preview shows the steps in red and a person confirms them
                item.update(result="draft", reason=danger.HELD)
                continue
            _approve(db, settings, tenant_id, item, can_approve, user_id, ip)
        out["devices"] = res
    if wifi:
        out["wifi"] = _wifi(db, settings, box, tenant_id, site_id, can_approve, user_id, ip)
    for item in out["devices"] + ([out["wifi"]] if out["wifi"] else []):
        if item.get("command_id"):
            kick(db, settings, box, tenant_id, item["device_id"])
    return out


def is_managed(db: Database, tenant_id: Any, device_id: Any) -> bool:
    with tenant_scope(db, tenant_id) as tx:
        return tx.fetchone("SELECT 1 FROM device WHERE id = %(d)s AND managed_at IS NOT NULL",
                           {"d": str(device_id)}) is not None


def override_for(desired: dict, state: dict, site_vids: list[int]) -> dict | None:
    """Port of a managed switch: desired VLANs from the editor / profile → device intent exception.
    None = the port VLAN does not change. All site networks tagged = trunk (like the built-in profile)."""
    disabled = bool(desired.get("disabled", state.get("disabled")))
    pvid = int(desired.get("pvid") or state.get("pvid") or 1)
    raw = desired["tagged"] if "tagged" in desired else state.get("tagged") or []
    tagged = sorted({int(x) for x in raw if str(x).isdigit()} - {pvid})
    same = (disabled == bool(state.get("disabled")) and pvid == int(state.get("pvid") or 1)
            and tagged == sorted({int(x) for x in state.get("tagged") or [] if str(x).isdigit()} - {pvid}))
    if same:
        return None
    if disabled:
        return {"mode": "off"}
    others = [v for v in site_vids if v != pvid]
    if tagged and others and set(others) <= set(tagged):
        return {"mode": "trunk"}
    if not tagged:
        return {"mode": "access", "vlan": pvid}
    return {"mode": "hybrid", "vlan": pvid, "tagged": tagged}


def _device_drift(db: Database, settings: Settings, tenant_id: Any, device_id: Any) -> dict[str, list[str]]:
    """Drift of one managed device before its change (see `drift`)."""
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("SELECT site_id, managed_at FROM device WHERE id = %(d)s", {"d": str(device_id)})
    if not r or not r["site_id"] or r["managed_at"] is None:
        return {}
    return drift(db, settings, tenant_id, r["site_id"], only={str(device_id)})


def port_vlans(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, device_id: Any,
               items: dict[str, dict], user_id: Any = None, ip: str | None = None, *, can_approve: bool = True) -> dict | None:
    """Port VLANs of a managed device: stores the exceptions into the device intent and reconciles (this device only).
    None = no VLAN change. A change the model would refuse (e.g. the uplink as access) is not saved."""
    from .netsvc import device_view

    before = _device_drift(db, settings, tenant_id, device_id)
    ctl = device_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        d = takeover._device(tx, device_id)
        if d["managed_at"] is None:
            raise ServiceError("zařízení není řízené")
        site_intent = takeover.load_intent(tx, d["site_id"]) if d["site_id"] else None
        if not site_intent:
            raise ServiceError("lokalita nemá sítě")
        inv = inventory.load(tx, device_id)
        if not inv:
            raise ServiceError("inventura zařízení zatím neproběhla")
        vids = [int(n["vlan_id"]) for n in site_intent["networks"]]
        old = takeover.load_device_intent(tx, device_id)
        ports = dict(old["ports"] or {})
        bonds = [dict(x) for x in old["bonds"]]
        by_bond = {x["name"]: x for x in bonds}
        changed = []
        for port, desired in items.items():
            try:
                st = portcfg.port_state(inv, port)
            except portcfg.PortError as e:
                raise ServiceError(str(e)) from e
            o = override_for(desired, st, vids)
            if o is None:
                continue
            if port in by_bond:
                # the VLAN of a bond (LACP) belongs to the bond, not the port
                if o["mode"] == "off":
                    raise ServiceError(f"{port}: LACP nejde vypnout – zruš ho")
                for k in ("mode", "vlan", "tagged"):
                    by_bond[port].pop(k, None)
                by_bond[port].update(o)
            else:
                ports[port] = o
            changed.append(port)
        if not changed:
            return None
        site_id = _store(tx, tenant_id, d, inv, site_intent, old, {"ports": ports, "bonds": bonds}, ctl, user_id, ip,
                         {"ports": changed})
    return site(db, settings, box, tenant_id, site_id, user_id, ip, can_approve=can_approve, wifi=False,
                only={str(device_id)}, drift=before)


def _store(tx, tenant_id: Any, d: dict, inv: dict, site_intent: dict, old: dict, change: dict, ctl: dict,
           user_id: Any, ip: str | None, what: dict) -> Any:
    """Validates the new device intent with the model (new blockers = the change is not saved), saves it and writes the audit."""
    names = {p["name"] for p in switchcfg.physical_ports(inv)}
    try:
        new = intent.validate_device({"ports": change.get("ports", old["ports"] or {}), "mgmt": old["mgmt"] or {},
                                      "role": old["role"], "bonds": change.get("bonds", old["bonds"]),
                                      "mng_port": old.get("mng_port")},
                                     site_intent, names or None)
    except intent.IntentError as e:
        raise ServiceError(str(e)) from e
    if not (old["mgmt"] or {}).get("mode"):
        new["mgmt"] = {}
    before, _x = takeover._model(tx, d, inv, ctl=ctl)
    model, _di = takeover._model(tx, d, inv, new, ctl=ctl)
    bad = [b for b in model["blockers"] if b not in before["blockers"]]
    if bad:
        raise ServiceError("změnu nelze: " + "; ".join(bad))
    takeover.save_device_intent(tx, tenant_id, d["id"], new, user_id)
    audit(tx, "device.intent", tenant_id=tenant_id, user_id=user_id, target=f"device:{d['id']}",
          before={"ports": old["ports"], "bonds": old["bonds"]},
          after={"ports": new["ports"], "bonds": new["bonds"], **what}, ip=ip)
    return d["site_id"]


def bond(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, device_id: Any, kind: str, params: dict,
         user_id: Any = None, ip: str | None = None, *, can_approve: bool = True) -> dict:
    """LACP on a managed device: the bond is part of the device intent, the reconcile creates / removes it.
    Members are any ports – they need not be adjacent."""
    from . import bondcfg
    from .netsvc import device_view

    before = _device_drift(db, settings, tenant_id, device_id)
    ctl = device_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        d = takeover._device(tx, device_id)
        if d["managed_at"] is None:
            raise ServiceError("zařízení není řízené")
        site_intent = takeover.load_intent(tx, d["site_id"]) if d["site_id"] else None
        if not site_intent:
            raise ServiceError("lokalita nemá sítě")
        inv = inventory.load(tx, device_id)
        if not inv:
            raise ServiceError("inventura zařízení zatím neproběhla")
        old = takeover.load_device_intent(tx, device_id)
        bonds = [dict(x) for x in old["bonds"]]
        if kind == "bond_remove":
            name = str(params.get("name") or "")
            if not any(x["name"] == name for x in bonds):
                raise ServiceError("rušit jde jen LACP vytvořené controllerem")
            bonds = [x for x in bonds if x["name"] != name]
            what = {"bond_removed": name}
        else:
            members = [str(x) for x in params.get("ports") or []]
            used = {str(x["name"]) for x in bonds}
            name, n = None, 1
            taken = used | {str(i.get("name")) for i in inv.get("interfaces") or [] if isinstance(i, dict)}
            while name is None:
                name = None if f"{bondcfg.PREFIX}{n}" in taken else f"{bondcfg.PREFIX}{n}"
                n += 1
            item: dict[str, Any] = {"name": name, "ports": members, "mode": "trunk",
                                    "lacp_rate": str(params.get("lacp_rate") or "30secs"),
                                    "hash": str(params.get("hash") or "layer-2-and-3")}
            vlan = params.get("vlan") if isinstance(params.get("vlan"), dict) else None
            if params.get("profile_id") not in (None, ""):
                from . import profiles

                prof = profiles.expand(profiles.get(tx, int(params["profile_id"])), profiles.site_vlans(tx, device_id))
                vlan = {k: prof.get(k) for k in ("pvid", "tagged") if prof.get(k) is not None}
            if not vlan and members:
                # default: take the VLAN from the first port (as for monitored devices)
                try:
                    st0 = portcfg.port_state(inv, members[0])
                    vlan = {"pvid": st0.get("pvid"), "tagged": st0.get("tagged") or []}
                except portcfg.PortError:
                    vlan = None
            if vlan and vlan.get("pvid"):
                vids = [int(v["vlan_id"]) for v in site_intent["networks"]]
                o = override_for({"pvid": vlan.get("pvid"), "tagged": vlan.get("tagged") or [], "disabled": False},
                                 {"pvid": None, "tagged": None, "disabled": False}, vids)
                if o and o["mode"] != "off":
                    item.update(o)
            bonds.append(item)
            what = {"bond": name}
        site_id = _store(tx, tenant_id, d, inv, site_intent, old, {"bonds": bonds}, ctl, user_id, ip, what)
    out = site(db, settings, box, tenant_id, site_id, user_id, ip, can_approve=can_approve, wifi=False,
               only={str(device_id)}, drift=before)
    return {"apply": out, "managed": True, "summary": ("LACP zrušeno" if kind == "bond_remove" else f"LACP {what['bond']}")}


def split(desired: dict) -> tuple[dict, dict]:
    """Port request → (VLAN part for the intent, the rest for the port plan: PoE, description, edge, watchdog…)."""
    return ({k: v for k, v in desired.items() if k in VLAN_KEYS},
            {k: v for k, v in desired.items() if k not in VLAN_KEYS})
