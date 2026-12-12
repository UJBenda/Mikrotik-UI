"""Bezdrátový spoj bod–více bodů (PtMP, maketa 50): režim rádia, klienti vysílače, hlídání výpadku klienta.

Rádio = `ref`: `ext:<uuid>` (cizí zařízení – Ubiquiti airOS) nebo `dev:<uuid>:<rozhraní>` (rádio MikroTiku).

- **Režim** (`wradio.role`): auto / ptp / ptmp_ap (vysílač) / ptmp_sta (klient) / wifi. Auto = podle zařízení:
  airOS AP s víc než jednou stanicí nebo v režimu ap-ptmp, MikroTik rozhraní, ke kterému se připojují dva a více
  spravovaných klientů (wlink). Zvolený režim má přednost.
- **Klienti vysílače** (`wstation`): viděné v registraci (u airOS každý dotaz, u MikroTiku hledání spojů) nebo
  přiřazené ručně ze seznamu. U klienta jde vybrat jeho AP (`wradio.ap_ref`).
- **Hlídání:** klient vysílače, který teď připojený není a naposledy byl vidět před víc než `lost_min` minutami
  → upozornění `ptmp_lost`; klient s vybraným AP, který je připojený k jinému → `ptmp_wrong_ap`.
- **Páteř:** rádia spojů (PtP, PtMP, klienti) se vyřadí z plánování kanálů Wi-Fi a z CAPsMANu – optimalizace by
  je jinak mohla přeladit a spoje by spadly (`backbone`).
"""
from __future__ import annotations

import re
from typing import Any

from .db import Database, Tx, tenant_scope
from .services import NotFound, ServiceError, _s, audit

ROLES = ("auto", "ptp", "ptmp_ap", "ptmp_sta", "wifi")
REF_RE = re.compile(r"^(ext:[0-9a-f-]{36}|dev:[0-9a-f-]{36}:[A-Za-z0-9._-]{1,40})$")
MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def _mac(v: Any) -> str:
    return str(v or "").strip().upper()


def check_ref(v: Any) -> str:
    s = str(v or "")
    if not REF_RE.fullmatch(s):
        raise ServiceError("neplatné rádio")
    return s


def roles(tx: Tx, site_id: Any) -> dict[str, dict]:
    return {r["ref"]: r for r in tx.fetchall(
        "SELECT ref, role, ap_ref, lost_min FROM wradio WHERE site_id = %(s)s", {"s": str(site_id)})}


# --- rádia lokality --------------------------------------------------------------------------------------------

def radios(tx: Tx, site_id: Any) -> list[dict]:
    """Všechna rádia lokality: cizí zařízení (airOS) a bezdrátová rozhraní MikroTiků.
    [{ref, name, mac, kind, mode, model}] – podklad pro výběr AP / klienta ze seznamu."""
    from . import inventory, wlink

    out = []
    for r in tx.fetchall("SELECT id, kind, name, address, data FROM ext_device WHERE site_id = %(s)s ORDER BY name, address",
                         {"s": str(site_id)}):
        d = r["data"] or {}
        if r["kind"] != "airos":
            continue
        out.append({"ref": f"ext:{r['id']}", "name": r["name"] or r["address"], "mac": _mac(d.get("mac")),
                    "kind": "airos", "mode": d.get("mode"), "model": d.get("model")})
    for d in tx.fetchall("""SELECT id, identity, serial, model FROM device WHERE site_id = %(s)s
                            AND state IN ('adopted', 'offline') ORDER BY identity""", {"s": str(site_id)}):
        inv = inventory.load(tx, d["id"], ["wifi", "wireless", "wgig", "interfaces"])
        for mac, (iface, kind, ap) in sorted(wlink._radio_macs(inv).items(), key=lambda x: x[1][0]):
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", iface):
                continue
            out.append({"ref": f"dev:{d['id']}:{iface}", "name": f"{d['identity'] or d['serial']} · {iface}", "mac": mac,
                        "kind": kind, "mode": "ap" if ap else "sta", "model": d["model"]})
    return out


def _ext_rows(tx: Tx, site_id: Any) -> list[dict]:
    from .extdev import _ROWS_SQL

    return tx.fetchall(_ROWS_SQL + " WHERE e.site_id = %(s)s AND e.kind = 'airos'", {"s": str(site_id)})


def connected(tx: Tx, site_id: Any) -> dict[str, dict[str, dict]]:
    """Kdo je teď připojený k vysílačům: {ap_ref: {mac: {name, signal, cap, sta_ref}}}.
    airOS: stanice z posledního dotazu AP (jen čerstvý stav); MikroTik: registrační tabulka z inventury."""
    from . import extdev, inventory

    out: dict[str, dict[str, dict]] = {}
    rows = _ext_rows(tx, site_id)
    by_mac = {_mac((r.get("data") or {}).get("mac")): f"ext:{r['id']}" for r in rows if (r.get("data") or {}).get("mac")}
    for r in rows:
        d = r.get("data") or {}
        if d.get("mode") != "ap" or not extdev._usable(r):
            continue
        st = out.setdefault(f"ext:{r['id']}", {})
        for ln in d.get("links") or []:
            st[_mac(ln.get("peer_mac"))] = {"name": ln.get("peer_name") or "", "signal": ln.get("signal"),
                                            "remote_signal": ln.get("remote_signal"), "cap": ln.get("cap_dl"),
                                            "cap_ul": ln.get("cap_ul"), "sta_ref": by_mac.get(_mac(ln.get("peer_mac")))}
    rl = roles(tx, site_id)
    aps = mikrotik_aps(tx, site_id, rl)
    devs = {r.split(":")[1] for r in aps}
    radio_owner = {x["mac"]: x for x in radios(tx, site_id)} if aps else {}
    for did in devs:
        inv = inventory.load(tx, did, ["wifi_clients", "wireless_clients", "wgig_monitor"])
        regs = [r for r in (inv.get("wifi_clients") or []) + (inv.get("wireless_clients") or []) if isinstance(r, dict)]
        regs += [{"interface": m.get("name"), "mac-address": m.get("remote-address"), "signal": m.get("rssi")}
                 for m in inv.get("wgig_monitor") or [] if isinstance(m, dict) and str(m.get("connected")).lower() in ("true", "yes")]
        for g in regs:
            ref = f"dev:{did}:{g.get('interface')}"
            if ref not in aps:
                continue
            mac = _mac(g.get("mac-address"))
            own = radio_owner.get(mac) or {}
            sig = g.get("signal") or g.get("signal-strength")
            try:
                sig = int(str(sig).split("@")[0])
            except (TypeError, ValueError):
                sig = None
            out.setdefault(ref, {})[mac] = {"name": own.get("name") or str(g.get("comment") or ""), "signal": sig,
                                            "remote_signal": None, "cap": None, "cap_ul": None, "sta_ref": own.get("ref")}
    return out


def mikrotik_aps(tx: Tx, site_id: Any, rl: dict[str, dict] | None = None) -> set[str]:
    """Rozhraní MikroTiků, která jsou vysílačem spoje: zvolený režim ptmp_ap / ptp, nebo AP strana dvou a více
    spojů se spravovanými klienty (wlink)."""
    rl = rl if rl is not None else roles(tx, site_id)
    out = {r for r, x in rl.items() if r.startswith("dev:") and x["role"] in ("ptmp_ap", "ptp")}
    for r in tx.fetchall("""SELECT a_device, a_iface, count(*) AS n FROM wlink WHERE site_id = %(s)s AND kind <> 'foreign'
                            GROUP BY a_device, a_iface""", {"s": str(site_id)}):
        ref = f"dev:{r['a_device']}:{r['a_iface']}"
        if rl.get(ref, {}).get("role") in (None, "auto") and r["n"] >= 2:
            out.add(ref)
    return out


def backbone(tx: Tx, site_id: Any) -> set[tuple[str, str]]:
    """(zařízení, rozhraní) rádií spojů – nepatří do plánování kanálů Wi-Fi ani do CAPsMANu."""
    out = set()
    for r in tx.fetchall("""SELECT a_device, a_iface, b_device, b_iface FROM wlink WHERE site_id = %(s)s AND kind <> 'foreign'""",
                         {"s": str(site_id)}):
        out.add((str(r["a_device"]), r["a_iface"]))
        out.add((str(r["b_device"]), r["b_iface"]))
    for ref, x in roles(tx, site_id).items():
        if ref.startswith("dev:"):
            _p, did, iface = ref.split(":", 2)
            if x["role"] in ("ptp", "ptmp_ap", "ptmp_sta"):
                out.add((did, iface))
            elif x["role"] == "wifi":
                out.discard((did, iface))
    return out


def ap_role(ref: str, rl: dict[str, dict], data: dict | None, n_sta: int) -> str:
    """Režim vysílače: zvolený, jinak podle zařízení (airOS ap-ptmp nebo víc stanic = PtMP)."""
    r = (rl.get(ref) or {}).get("role") or "auto"
    if r != "auto":
        return r
    if data is not None:
        if data.get("mode") == "sta":
            return "ptmp_sta" if not data.get("ptp") else "ptp"
        if data.get("ptp") and n_sta <= 1:
            return "ptp"
    return "ptmp_ap" if n_sta >= 2 or (data is not None and data.get("mode") == "ap" and not data.get("ptp")) else "ptp"


# --- zápis viděných klientů -----------------------------------------------------------------------------------

def seen(tx: Tx, tenant_id: Any, site_id: Any, ap_ref: str, stations: list[dict]) -> None:
    """Klienti, které vysílač právě vidí (každý dotaz airOS, u MikroTiku hledání spojů)."""
    for s in stations:
        mac = _mac(s.get("mac"))
        if not MAC_RE.fullmatch(mac):
            continue
        tx.execute(
            """INSERT INTO wstation (tenant_id, site_id, ap_ref, sta_mac, sta_ref, name, last_seen)
               VALUES (%(t)s, %(s)s, %(a)s, %(m)s, %(r)s, %(n)s, now())
               ON CONFLICT (site_id, ap_ref, sta_mac) DO UPDATE SET last_seen = now(),
                   name = CASE WHEN EXCLUDED.name <> '' THEN EXCLUDED.name ELSE wstation.name END,
                   sta_ref = coalesce(EXCLUDED.sta_ref, wstation.sta_ref)""",
            {"t": str(tenant_id), "s": str(site_id), "a": ap_ref, "m": mac, "r": s.get("sta_ref"),
             "n": str(s.get("name") or "")[:100]})


def record_mikrotik(tx: Tx, tenant_id: Any, site_id: Any) -> None:
    """Krok hledání spojů: klienti vysílačů MikroTiků do evidence (last_seen)."""
    for ap_ref, st in connected(tx, site_id).items():
        if ap_ref.startswith("dev:"):
            seen(tx, tenant_id, site_id, ap_ref, [{"mac": m, **v} for m, v in st.items()])


# --- nastavení ---------------------------------------------------------------------------------------------

def _radio_in_site(tx: Tx, site_id: Any, ref: str) -> dict:
    r = next((x for x in radios(tx, site_id) if x["ref"] == ref), None)
    if r is None:
        raise NotFound("rádio v lokalitě není")
    return r


def set_role(db: Database, tenant_id: Any, site_id: Any, data: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """{ref, role, ap_ref?, lost_min?} – režim rádia; u klienta PtMP jeho AP."""
    if not isinstance(data, dict):
        raise ServiceError("nastavení musí být objekt")
    ref = check_ref(data.get("ref"))
    role = str(data.get("role") or "auto")
    if role not in ROLES:
        raise ServiceError("režim: auto, ptp, ptmp_ap, ptmp_sta nebo wifi")
    ap_ref = check_ref(data["ap_ref"]) if data.get("ap_ref") and role == "ptmp_sta" else None
    try:
        lost = int(data.get("lost_min") or 5)
    except (TypeError, ValueError):
        lost = 0
    if not 1 <= lost <= 1440:
        raise ServiceError("výpadek klienta: po 1–1440 minutách")
    with tenant_scope(db, tenant_id) as tx:
        r = _radio_in_site(tx, site_id, ref)
        if ap_ref:
            if ap_ref == ref:
                raise ServiceError("klient nemůže být svým vlastním AP")
            _radio_in_site(tx, site_id, ap_ref)
        before = roles(tx, site_id).get(ref)
        tx.execute(
            """INSERT INTO wradio (tenant_id, site_id, ref, role, ap_ref, lost_min, updated_by)
               VALUES (%(t)s, %(s)s, %(r)s, %(ro)s, %(a)s, %(l)s, %(u)s)
               ON CONFLICT (site_id, ref) DO UPDATE SET role = EXCLUDED.role, ap_ref = EXCLUDED.ap_ref,
                   lost_min = EXCLUDED.lost_min, updated_by = EXCLUDED.updated_by, updated_at = now()""",
            {"t": str(tenant_id), "s": str(site_id), "r": ref, "ro": role, "a": ap_ref, "l": lost, "u": _s(user_id)})
        audit(tx, "wradio.role", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before=dict(before) if before else None,
              after={"ref": ref, "radio": r["name"], "role": role, "ap_ref": ap_ref, "lost_min": lost}, ip=ip)
    return {"ref": ref, "role": role, "ap_ref": ap_ref, "lost_min": lost}


def add_station(db: Database, tenant_id: Any, site_id: Any, data: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Ruční přiřazení klienta k vysílači: {ap_ref, sta_ref} (rádio ze seznamu) nebo {ap_ref, mac, name}."""
    if not isinstance(data, dict):
        raise ServiceError("klient musí být objekt")
    ap_ref = check_ref(data.get("ap_ref"))
    with tenant_scope(db, tenant_id) as tx:
        ap = _radio_in_site(tx, site_id, ap_ref)
        if data.get("sta_ref"):
            sta = _radio_in_site(tx, site_id, check_ref(data["sta_ref"]))
            if sta["ref"] == ap_ref:
                raise ServiceError("vysílač nemůže být svým klientem")
            mac, name, sref = sta["mac"], sta["name"], sta["ref"]
        else:
            mac, name, sref = _mac(data.get("mac")), str(data.get("name") or "").strip()[:100], None
        if not MAC_RE.fullmatch(mac):
            raise ServiceError("klient: MAC adresa rádia (AA:BB:CC:DD:EE:FF)")
        tx.execute(
            """INSERT INTO wstation (tenant_id, site_id, ap_ref, sta_mac, sta_ref, name, manual)
               VALUES (%(t)s, %(s)s, %(a)s, %(m)s, %(r)s, %(n)s, true)
               ON CONFLICT (site_id, ap_ref, sta_mac) DO UPDATE SET manual = true,
                   sta_ref = coalesce(EXCLUDED.sta_ref, wstation.sta_ref),
                   name = CASE WHEN EXCLUDED.name <> '' THEN EXCLUDED.name ELSE wstation.name END""",
            {"t": str(tenant_id), "s": str(site_id), "a": ap_ref, "m": mac, "r": sref, "n": name})
        audit(tx, "wradio.station_add", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"ap_ref": ap_ref, "ap": ap["name"], "mac": mac, "name": name, "sta_ref": sref}, ip=ip)
    return {"ap_ref": ap_ref, "mac": mac, "name": name}


def remove_station(db: Database, tenant_id: Any, site_id: Any, ap_ref: Any, mac: Any, user_id: Any = None,
                   ip: str | None = None) -> None:
    """Klient už k vysílači nepatří (přestane se hlídat; když ho AP uvidí znovu, objeví se zase)."""
    ap_ref, mac = check_ref(ap_ref), _mac(mac)
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("""DELETE FROM wstation WHERE site_id = %(s)s AND ap_ref = %(a)s AND sta_mac = %(m)s
                           RETURNING name""", {"s": str(site_id), "a": ap_ref, "m": mac})
        if not r:
            raise NotFound("klient u vysílače není")
        audit(tx, "wradio.station_remove", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"ap_ref": ap_ref, "mac": mac, "name": r["name"]}, ip=ip)


# --- pohled a upozornění ------------------------------------------------------------------------------------

def site_view(tx: Tx, site_id: Any) -> dict:
    """Vysílače lokality s klienty (známí + teď připojení) a seznam rádií pro výběr."""
    rl = roles(tx, site_id)
    conn = connected(tx, site_id)
    rad = radios(tx, site_id)
    names = {x["ref"]: x["name"] for x in rad}
    ext = {f"ext:{r['id']}": r.get("data") or {} for r in _ext_rows(tx, site_id)}
    known: dict[str, list[dict]] = {}
    for s in tx.fetchall("""SELECT ap_ref, sta_mac, sta_ref, name, manual, last_seen,
                                   (extract(epoch FROM now() - last_seen) / 60)::int AS ago_min
                            FROM wstation WHERE site_id = %(s)s ORDER BY name, sta_mac""", {"s": str(site_id)}):
        known.setdefault(s["ap_ref"], []).append(s)
    aps = []
    for ref in sorted(set(conn) | set(known) | {r for r, x in rl.items() if x["role"] in ("ptmp_ap", "ptp")}):
        now = conn.get(ref, {})
        sts = {}
        for s in known.get(ref, []):
            sts[s["sta_mac"]] = {"mac": s["sta_mac"], "name": s["name"], "sta_ref": s["sta_ref"], "manual": s["manual"],
                                 "last_seen": s["last_seen"], "ago_min": s["ago_min"], "connected": False}
        for mac, v in now.items():
            x = sts.setdefault(mac, {"mac": mac, "name": v["name"], "sta_ref": v["sta_ref"], "manual": False,
                                     "last_seen": None, "ago_min": 0})
            x.update({"connected": True, "signal": v["signal"], "remote_signal": v["remote_signal"], "cap": v["cap"],
                      "cap_ul": v["cap_ul"], "name": x["name"] or v["name"], "sta_ref": x["sta_ref"] or v["sta_ref"]})
        for x in sts.values():
            x["sta_name"] = names.get(x["sta_ref"] or "") or x["name"] or x["mac"]
        role = ap_role(ref, rl, ext.get(ref), len(sts))
        aps.append({"ref": ref, "name": names.get(ref) or ref, "role": role, "set_role": (rl.get(ref) or {}).get("role", "auto"),
                    "lost_min": (rl.get(ref) or {}).get("lost_min", 5), "essid": (ext.get(ref) or {}).get("essid"),
                    "freq": (ext.get(ref) or {}).get("freq"), "chanbw": (ext.get(ref) or {}).get("chanbw"),
                    "stations": sorted(sts.values(), key=lambda x: (not x["connected"], x["sta_name"]))})
    return {"aps": aps, "radios": rad,
            "roles": {r: {"role": x["role"], "ap_ref": x["ap_ref"], "lost_min": x["lost_min"]} for r, x in rl.items()}}


def lost(view: dict) -> list[dict]:
    """Klienti vysílačů PtMP, kteří odpadli: [{ap, sta, minutes, manual}] (čisté, bez DB)."""
    out = []
    for ap in view["aps"]:
        if ap["role"] != "ptmp_ap":
            continue
        for s in ap["stations"]:
            if s["connected"]:
                continue
            ago = s["ago_min"]
            if ago is None:            # ručně přiřazený, ještě nikdy neviděný – počítá se od přiřazení
                continue
            if ago >= ap["lost_min"]:
                out.append({"ap": ap, "sta": s, "minutes": ago})
    return out


def wrong_ap(view: dict) -> list[dict]:
    """Klient s vybraným AP, který je teď připojený k jinému vysílači."""
    where: dict[str, str] = {}
    for ap in view["aps"]:
        for s in ap["stations"]:
            if s["connected"] and s.get("sta_ref"):
                where[s["sta_ref"]] = ap["ref"]
    names = {x["ref"]: x["name"] for x in view["radios"]}
    out = []
    for ref, x in view["roles"].items():
        if x["role"] == "ptmp_sta" and x["ap_ref"] and ref in where and where[ref] != x["ap_ref"]:
            out.append({"sta": names.get(ref, ref), "ref": ref, "now": names.get(where[ref], where[ref]),
                        "want": names.get(x["ap_ref"], x["ap_ref"])})
    return out


def _anchor(tx: Tx, site_id: Any, ref: str) -> str | None:
    if ref.startswith("dev:"):
        return ref.split(":")[1]
    r = tx.fetchone("""SELECT id FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline')
                       ORDER BY (role::text = 'gateway') DESC, adopted_at NULLS LAST LIMIT 1""", {"s": str(site_id)})
    return str(r["id"]) if r else None


def alerts(tx: Tx) -> list[dict]:
    out = []
    for site in tx.fetchall("""SELECT DISTINCT s.id, s.tenant_id FROM site s
                               WHERE EXISTS (SELECT 1 FROM wstation w WHERE w.site_id = s.id)
                                  OR EXISTS (SELECT 1 FROM wradio r WHERE r.site_id = s.id)"""):
        v = site_view(tx, site["id"])
        for x in lost(v):
            if x["ap"]["ref"].startswith("dev:") and str(x["sta"].get("sta_ref") or "").startswith("dev:"):
                continue                # spoj mezi dvěma MikroTiky hlídá wlink („spoj je dole“)
            dev = _anchor(tx, site["id"], x["ap"]["ref"])
            if dev:
                out.append({"tenant_id": site["tenant_id"], "device_id": dev, "kind": "ptmp_lost",
                            "subject": f"{x['ap']['ref']}|{x['sta']['mac']}", "severity": "warning",
                            "message": f"{x['sta']['sta_name']} odpadl od vysílače {x['ap']['name']} "
                                       f"(naposledy připojen před {x['minutes']} min)"})
        for x in wrong_ap(v):
            dev = _anchor(tx, site["id"], x["ref"])
            if dev:
                out.append({"tenant_id": site["tenant_id"], "device_id": dev, "kind": "ptmp_wrong_ap", "subject": x["ref"],
                            "severity": "info", "message": f"{x['sta']} je připojený k vysílači {x['now']}, čeká se {x['want']}"})
    return out
