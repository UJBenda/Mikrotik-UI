"""One-step adoption (UniFi "Adopt & forget").

After "Approve and set up" the worker leads the device all the way to the target state; the state is in
`device.adopt_flow`:

provision → inventory → [wifi_pkg] → takeover → [takeover_wait] → wifi → done

- provision: F0 (tunnel, account, check-in) – waits for the `adopted` state,
- inventory: a fresh inventory after approval,
- wifi_pkg: role AP + switch and a wrong Wi-Fi driver → command `wifi_package` (restart), waits for the new one,
- takeover: by the configuration class (switchcfg.classify):
  * factory / simple → clean takeover (reset with revert from a backup), without asking,
  * conforming (VLANs on one bridge) and custom → `needs_confirm`: the user chooses "Overwrite cleanly" (backup, reset,
    the configuration built from the intent) or "Keep for monitoring". A device is managed only from a clean
    configuration – the controller never merges into one that already runs (December 2026, after the core-switch
    incident); ports that today carry something else than the clean build would give them are counted in the message,
    the control dialog lists them and takes the selected ones into the device intent,
- wifi: the site CAPsMAN (picked by itself – the first managed switch) and deploying Wi-Fi to the new AP.

Waiting (no networks in the site, an AP without a managed switch with CAPsMAN) holds the step with an explanation
in `msg` and retries. The takeover goes the same way as manually (plan, commit-confirm, audit).
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from typing import Any

from . import inventory, packages, switchcfg, takeover
from .config import Settings
from .db import Database, Tx, operator_scope, tenant_scope
from .security import SecretBox
from .services import ServiceError, _s, audit, enqueue, kick

log = logging.getLogger("mtcontroller.adoptflow")
TARGETS = ("switch", "ap", "monitor")
FINAL = ("done", "failed", "needs_confirm")
PKG_TIMEOUT = dt.timedelta(minutes=30)
STEP_TIMEOUT = dt.timedelta(hours=2)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


_AP_MODEL = re.compile(r"^(cAP|wAP|hAP|Audience|Chateau|wsAP|mAP)", re.I)
_ROUTER_MODEL = re.compile(r"^(CCR|RB5009|RB4011|RB3011|RB1100|hEX|RB750|RB760|L009|RB2011UiAS-IN)", re.I)


def suggest_target(model: str | None, has_networks: bool) -> str:
    """Default role by model (same as the adoption dialog): AP series → AP + switch, routers → monitor only."""
    m = str(model or "")
    if _AP_MODEL.match(m):
        return "ap" if has_networks else "switch"
    if _ROUTER_MODEL.match(m):
        return "monitor"
    return "switch"


def start(tx: Tx, tenant_id: Any, device_id: Any, target: str, ap_group: str | None, user_id: Any,
          can_apply: bool, auto: bool = False) -> dict | None:
    """On adoption approval: target role and AP group into the device intent, chain from provisioning."""
    if target not in TARGETS:
        raise ServiceError("role: switch, AP + switch, nebo jen sledovat")
    if target == "monitor":
        tx.execute("UPDATE device SET adopt_flow = NULL WHERE id = %(d)s", {"d": str(device_id)})
        return None
    tx.execute(
        """INSERT INTO device_intent (tenant_id, device_id, role, ap_group, updated_by)
           VALUES (%(t)s, %(d)s, %(r)s, %(g)s, %(u)s)
           ON CONFLICT (device_id) DO UPDATE SET role = EXCLUDED.role, ap_group = EXCLUDED.ap_group,
               updated_by = EXCLUDED.updated_by, updated_at = now()""",
        {"t": str(tenant_id), "d": str(device_id), "r": target, "g": ap_group if target == "ap" else None,
         "u": _s(user_id)})
    flow = {"target": target, "step": "provision", "msg": "zakládám správu (tunel, účet, check-in)",
            "user": _s(user_id), "can_apply": bool(can_apply), "started": _now(), "at": _now()}
    if auto:
        flow["auto"] = True  # approved without a human: without asking, only a factory configuration is taken over
    _save(tx, device_id, flow)
    return flow


def _save(tx: Tx, device_id: Any, flow: dict) -> None:
    tx.execute("UPDATE device SET adopt_flow = %(f)s WHERE id = %(d)s", {"f": flow, "d": str(device_id)})


def _go(tx: Tx, tenant_id: Any, device_id: Any, flow: dict, step: str, msg: str, **extra) -> dict:
    changed = flow.get("step") != step
    flow = {**flow, **extra, "step": step, "msg": msg, "at": _now() if changed else flow.get("at", _now())}
    _save(tx, device_id, flow)
    if changed:
        audit(tx, "device.adopt_flow", tenant_id=tenant_id, target=f"device:{device_id}", after={"step": step, "msg": msg})
    return flow


def _age(flow: dict) -> dt.timedelta:
    try:
        return dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(flow.get("at"))
    except (TypeError, ValueError):
        return dt.timedelta(0)


def decide(tx: Tx, tenant_id: Any, device_id: Any, action: str, user_id: Any = None, ip: str | None = None) -> dict | None:
    """The user's decision on a custom configuration: overwrite cleanly / monitor only / try again."""
    d = tx.fetchone("SELECT adopt_flow, managed_at FROM device WHERE id = %(d)s", {"d": str(device_id)})
    if not d or not d["adopt_flow"]:
        raise ServiceError("zařízení nemá rozběhnutou adopci")
    flow = d["adopt_flow"]
    audit(tx, "device.adopt_decide", tenant_id=tenant_id, user_id=user_id, target=f"device:{device_id}",
          after={"action": action, "step": flow.get("step")}, ip=ip)
    if action == "monitor":
        tx.execute("UPDATE device SET adopt_flow = NULL WHERE id = %(d)s", {"d": str(device_id)})
        return None
    if action == "overwrite":
        return _go(tx, tenant_id, device_id, {**flow, "user": _s(user_id) or flow.get("user")}, "takeover",
                   "převezmu načisto (uživatel potvrdil smazání vlastní konfigurace)", confirm_custom=True)
    if action == "retry":
        return _go(tx, tenant_id, device_id, flow, "inventory", "zkouším znovu od inventury")
    raise ServiceError("neznámá volba")


# --- jeden krok ----------------------------------------------------------------------------------------------

def _pick_capsman(tx: Tx, site_id: Any) -> str | None:
    """Site CAPsMAN: the first managed switch (most ports = backbone)."""
    best = None
    for d in takeover._site_devices(tx, site_id):
        if d["managed_at"] is None or d["role"] != "switch" or d["state"] != "adopted":
            continue
        n = len(switchcfg.physical_ports(inventory.load(tx, d["id"], ["ethernet"])))
        if best is None or n > best[0]:
            best = (n, str(d["id"]))
    return best[1] if best else None


def _set_capsman(tx: Tx, tenant_id: Any, site_id: Any, host: str) -> None:
    cur = takeover.load_intent(tx, site_id)
    wifi = {**(cur.get("wifi") or {}), "capsman_device_id": host}
    tx.execute("UPDATE site_policy SET data = %(d)s, updated_at = now() WHERE site_id = %(s)s AND module = 'intent'",
               {"d": {**cur, "wifi": wifi}, "s": str(site_id)})
    audit(tx, "site.capsman_auto", tenant_id=tenant_id, target=f"site:{site_id}", after={"capsman_device_id": host})


def step(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, device_id: Any) -> str | None:
    """Moves the chain of one device by a step. Returns the new step (or None when nothing happened)."""
    from . import autoapply
    from .netsvc import device_view

    after: list = []   # actions outside the transaction (plan approval, deployment, wake-up)
    ctl = device_view(db, settings)
    with tenant_scope(db, tenant_id) as tx:
        d = tx.fetchone(
            """SELECT id, state, site_id, managed_at, role::text AS role, adopt_flow, approved_at, inventory_at,
                      (inventory_at > now() - make_interval(mins => %(m)s)) AS fresh
               FROM device WHERE id = %(d)s FOR UPDATE""", {"d": str(device_id), "m": takeover.FRESH_MINUTES})
        if not d or not d["adopt_flow"] or d["adopt_flow"].get("step") in FINAL:
            return None
        flow = d["adopt_flow"]
        st = flow.get("step")
        if d["state"] == "removed":
            _go(tx, tenant_id, device_id, flow, "failed", "zařízení bylo odebráno")
            return "failed"
        if st == "provision":
            if d["state"] != "adopted":
                if _age(flow) > STEP_TIMEOUT:
                    _go(tx, tenant_id, device_id, flow, "failed", "provisioning se do 2 hodin nedokončil (tunel, check-in?)")
                    return "failed"
                return None
            _go(tx, tenant_id, device_id, flow, "inventory", "čekám na první inventuru")
            return "inventory"
        if st in ("inventory", "wifi_pkg"):
            started = flow.get("pkg_at") if st == "wifi_pkg" else flow.get("started")
            new_inv = d["fresh"] and d["inventory_at"] is not None and (
                not started or d["inventory_at"] > dt.datetime.fromisoformat(started))
            if not new_inv or d["state"] != "adopted":
                if st == "wifi_pkg" and _age(flow) > PKG_TIMEOUT:
                    _go(tx, tenant_id, device_id, flow, "failed", "výměna ovladače Wi-Fi se do 30 min neprojevila – zkontroluj zařízení")
                    return "failed"
                return None
            inv = inventory.load(tx, device_id)
            if flow["target"] == "ap":
                ws = packages.wifi_status(inv)
                if not ws["ok"]:
                    if ws["fix"] and st == "inventory":
                        enqueue(tx, tenant_id, device_id, "wifi_package", {}, flow.get("user"))
                        after.append(("kick",))
                        flow = _go(tx, tenant_id, device_id, flow, "wifi_pkg",
                                   f"měním ovladač Wi-Fi na {ws['fix']['install']} (restart)", pkg_at=_now())
                        st = "wifi_pkg"
                    else:
                        _go(tx, tenant_id, device_id, flow, "failed", f"Wi-Fi ovladač: {ws['problem']}")
                        return "failed"
            if st != "wifi_pkg" or packages.wifi_status(inv)["ok"]:
                flow = _go(tx, tenant_id, device_id, flow, "takeover", "převádím do řízení")
                st = "takeover"
        if st == "takeover":
            if _takeover(tx, settings, box, tenant_id, d, flow, after, ctl) == "plan":
                after.append(("plan",))
        elif st == "takeover_wait":
            p = tx.fetchone("SELECT status::text AS s FROM config_plan WHERE id = %(i)s", {"i": flow.get("plan_id")})
            s = (p or {}).get("s")
            if d["managed_at"] is not None:
                _go(tx, tenant_id, device_id, flow, "wifi", "nastavuji Wi-Fi lokality")
            elif s in ("rolled_back", "failed", "superseded", "discarded"):
                _go(tx, tenant_id, device_id, flow, "failed",
                    "převzetí se nepovedlo – zařízení se vrátilo do původní konfigurace (viz Aktivita → Změny)")
                return "failed"
            elif s == "draft" and _age(flow) > STEP_TIMEOUT:
                _go(tx, tenant_id, device_id, flow, "failed", "převzetí čeká na schválení déle než 2 hodiny")
                return "failed"
        elif st == "wifi":
            site_intent = takeover.load_intent(tx, d["site_id"]) or {}
            host = (site_intent.get("wifi") or {}).get("capsman_device_id")
            if not host and takeover.list_ssids(tx, d["site_id"]):
                host = _pick_capsman(tx, d["site_id"])
                if host:
                    _set_capsman(tx, tenant_id, d["site_id"], host)
            if host:
                after.append(("wifi",))
            _go(tx, tenant_id, device_id, flow, "done", "hotovo – zařízení je řízené")
        site_id = d["site_id"]
    # outside the device lock transaction
    for a in after:
        try:
            if a[0] == "kick":
                kick(db, settings, box, tenant_id, device_id)
            elif a[0] == "plan":
                _plan(db, settings, box, tenant_id, device_id)
            elif a[0] == "apply":
                autoapply.site(db, settings, box, tenant_id, site_id, flow.get("user"), None,
                               can_approve=flow.get("can_apply", True), wifi=False, only={str(device_id)})
            elif a[0] == "wifi":
                autoapply.site(db, settings, box, tenant_id, site_id, flow.get("user"), None,
                               can_approve=flow.get("can_apply", True), switches=False)
        except ServiceError as e:
            log.warning("adoption %s: %s", device_id, e)
            with tenant_scope(db, tenant_id) as tx:
                f = tx.fetchone("SELECT adopt_flow FROM device WHERE id = %(d)s", {"d": str(device_id)})["adopt_flow"]
                if f:
                    _go(tx, tenant_id, device_id, f, f["step"], f"{f['msg']} – {e}")
    with tenant_scope(db, tenant_id) as tx:
        cur = tx.fetchone("SELECT adopt_flow FROM device WHERE id = %(d)s", {"d": str(device_id)})["adopt_flow"]
    return (cur or {}).get("step")


def _takeover(tx: Tx, settings: Settings, box: SecretBox, tenant_id: Any, d: dict, flow: dict, after: list,
              ctl: dict | None = None) -> str | None:
    did = d["id"]
    if d["state"] != "adopted":
        return None
    inv = inventory.load(tx, did)
    model, _di = takeover._model(tx, takeover._device(tx, did), inv, ctl=ctl)
    if model is None:
        _go(tx, tenant_id, did, flow, "takeover", "čekám: lokalita nemá sítě (Nastavení lokality → Sítě)")
        return None
    if not d["fresh"]:
        _go(tx, tenant_id, did, flow, "takeover", "čekám na čerstvou inventuru")
        return None
    cls = switchcfg.classify(inv, model["role"])
    if (cls["class"] in ("custom", "conforming") or (flow.get("auto") and cls["class"] == "simple")) \
            and not flow.get("confirm_custom"):
        why = ", ".join(cls["custom"]) or ("VLAN na bridgi" if cls["class"] == "conforming" else "není tovární")
        # the ports that carry something else today: listed in the flow, the control dialog offers to take them over
        as_is = switchcfg.ports_as_is(inv, takeover.load_intent(tx, d["site_id"]) or {}, model) if d["site_id"] else {}
        _go(tx, tenant_id, did, flow, "needs_confirm",
            "zařízení má vlastní konfiguraci (" + why + ") – přepsat načisto, nebo ponechat ke sledování?",
            classification=cls["class"], removed=cls["removed"][:30], as_is=sorted(as_is, key=switchcfg._nat_key))
        return "needs_confirm"
    if model["blockers"]:
        # e.g. an AP without a managed switch with CAPsMAN – waits, retries
        if model["role"] == "ap" and any("CAPsMAN" in b for b in model["blockers"]):
            host = _pick_capsman(tx, d["site_id"])
            if host:
                _set_capsman(tx, tenant_id, d["site_id"], host)
                return None  # the next step already with CAPsMAN
        _go(tx, tenant_id, did, flow, "takeover", "čekám: " + "; ".join(model["blockers"]))
        return None
    return "plan"  # clean takeover: the plan is created outside the lock (its own transaction)


def run_all(db: Database, settings: Settings, box: SecretBox, limit: int = 50) -> int:
    """Worker step: moves running adoptions on (devices of all tenants)."""
    with operator_scope(db) as tx:
        rows = tx.fetchall(
            """SELECT tenant_id, id FROM device WHERE adopt_flow IS NOT NULL
               AND adopt_flow->>'step' NOT IN ('done', 'failed', 'needs_confirm') ORDER BY approved_at LIMIT %(n)s""",
            {"n": limit})
    n = 0
    for r in rows:
        try:
            n += 1 if step(db, settings, box, r["tenant_id"], r["id"]) else 0
        except Exception as e:  # noqa: BLE001 – one device must not stop the others
            log.warning("adoption %s: %s", r["id"], e)
    return n


def _plan(db: Database, settings: Settings, box: SecretBox, tenant_id: Any, device_id: Any) -> None:
    """Clean takeover (factory / simple / confirmed custom): plan, approval, wake-up."""
    from .plans import approve_plan

    with tenant_scope(db, tenant_id) as tx:
        flow = tx.fetchone("SELECT adopt_flow FROM device WHERE id = %(d)s", {"d": str(device_id)})["adopt_flow"]
    try:
        # the user confirmed "overwrite cleanly" with the ports that differ counted in the question (needs_confirm)
        res = takeover.create_takeover_plan(db, settings, box, tenant_id, device_id, bool(flow.get("confirm_custom")),
                                            flow.get("user"), confirm_ports=bool(flow.get("confirm_custom")))
    except ServiceError as e:
        with tenant_scope(db, tenant_id) as tx:
            _go(tx, tenant_id, device_id, flow, "takeover", f"čekám: {e}")
        return
    msg = "převzetí načisto – záloha, reset a nasazení podle sítí lokality (návrat ze zálohy při výpadku)"
    if flow.get("can_apply", True):
        try:
            approve_plan(db, settings, tenant_id, res["plan_id"], flow.get("user"))
            kick(db, settings, box, tenant_id, device_id)
        except ServiceError as e:
            msg = f"převzetí čeká na schválení: {e}"
    else:
        msg = "převzetí čeká na schválení správcem (Aktivita → Změny)"
    with tenant_scope(db, tenant_id) as tx:
        _go(tx, tenant_id, device_id, flow, "takeover_wait", msg, plan_id=res["plan_id"])
