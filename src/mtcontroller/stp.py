"""STP/RSTP/MSTP lokality (jen čtení): root bridge, role portů, rizika smyček.

Zdroj: inventura – /interface/bridge (protocol-mode), /interface/bridge/monitor
once (root-bridge, root-bridge-id, root-port), /interface/bridge/port (role,
forwarding) a sousedé (MNDP/LLDP) pro rozpoznání linek mezi spravovanými zařízeními.
"""

from __future__ import annotations

import re
from typing import Any

from .clients import uplink_ports

_BLOCKING_ROLES = {"alternate-port", "backup-port"}
_MAC = re.compile(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def root_mac(root_id: Any) -> str | None:
    """"0x8000.48:A9:8A:12:34:56" / "8000.48:A9:..." → "48:A9:8A:12:34:56"."""
    m = _MAC.search(str(root_id or ""))
    return m.group(1).upper() if m else None


def _groups(bridges: list[dict], key: str) -> str:
    """'mstp: sw1, sw2 · rstp: sw3' – kdo má jakou hodnotu (prázdná = „nenastaveno“)."""
    by: dict[str, list[str]] = {}
    for b in bridges:
        by.setdefault(b[key] or "nenastaveno", []).append(b["device"])
    return " · ".join(f"{v}: {', '.join(sorted(set(n)))}" for v, n in sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0])))


def consistency(bridges: list[dict]) -> list[dict]:
    """Nastavení STP, které musí být na všech switchích lokality stejné, jinak se strom rozpadne nebo počítá špatně.

    - protokol: MSTP a RSTP spolu mluví jen přes hranici regionu (každý RSTP switch je vlastní region),
    - MSTP region: jméno i revize musí sedět; switch s jiným (nebo prázdným) jménem je pro ostatní cizí region,
      jeho instance (MSTI) se nepropojí a blokování portů pak neodpovídá záměru,
    - způsob počítání ceny portu (short / long): při míchání vychází cena cest v jiných řádech a kořenový port
      i blokovaný port se zvolí jinak, než kdyby byly ceny srovnatelné."""
    act = [b for b in bridges if b["protocol"] != "none"]
    out: list[dict] = []
    if len({b["protocol"] for b in act}) > 1:
        out.append({"severity": "warning", "code": "stp_protocol",
                    "text": f"switche v lokalitě používají různý protokol STP ({_groups(act, 'protocol')}) – sjednoť ho"})
    mst = [b for b in act if b["protocol"] == "mstp"]
    if len({(b["region"], b["revision"]) for b in mst}) > 1:
        if len({b["region"] for b in mst}) > 1:
            out.append({"severity": "warning", "code": "mstp_region",
                        "text": f"MSTP: jméno regionu není všude stejné ({_groups(mst, 'region')}) – switche s jiným "
                                "jménem tvoří vlastní region a instance se mezi nimi nepropojí"})
        if len({b["revision"] for b in mst}) > 1:
            out.append({"severity": "warning", "code": "mstp_revision",
                        "text": f"MSTP: revize regionu není všude stejná ({_groups(mst, 'revision')})"})
    known = [b for b in act if b.get("cost_mode")]
    if len({b["cost_mode"] for b in known}) > 1:
        out.append({"severity": "warning", "code": "stp_cost_mode",
                    "text": f"způsob počítání ceny portu (port-cost-mode) není všude stejný ({_groups(known, 'cost_mode')}) – "
                            "ceny cest pak nejsou srovnatelné a STP volí kořenové a blokované porty jinak, než čekáš"})
    return out


def site_stp(devices: list[dict], invs: dict[str, dict]) -> dict:
    infra_macs: set[str] = set()
    owner: dict[str, str] = {}
    names = {str(d["id"]): d.get("identity") or d.get("serial") for d in devices}
    for d in devices:
        did = str(d["id"])
        inv = invs.get(did, {})
        for i in _rows(inv, "interfaces"):
            if i.get("mac-address"):
                mac = str(i["mac-address"]).upper()
                infra_macs.add(mac)
                owner[mac] = did
        for b in _rows(inv, "stp_bridges"):
            if b.get("current-mac-address"):
                mac = str(b["current-mac-address"]).upper()
                infra_macs.add(mac)
                owner[mac] = did

    bridges: list[dict] = []
    blocked: list[dict] = []
    warnings: list[dict] = []
    for d in devices:
        did = str(d["id"])
        inv = invs.get(did, {})
        label = names[did]
        uplinks = uplink_ports(inv, infra_macs)
        mon = {str(b.get("name")): b for b in _rows(inv, "stp_bridges")}
        ports_by_bridge: dict[str, list[str]] = {}
        for bp in _rows(inv, "bridge_ports"):
            if bp.get("bridge") and bp.get("interface") and not _true(bp.get("disabled")):
                ports_by_bridge.setdefault(str(bp["bridge"]), []).append(str(bp["interface"]))
        for br in _rows(inv, "bridges"):
            if _true(br.get("disabled")) or not br.get("name"):
                continue
            bname = str(br["name"])
            mode = str(br.get("protocol-mode") or "none")
            m = mon.get(bname, {})
            links = sorted(p for p in ports_by_bridge.get(bname, []) if p in uplinks)
            rid = m.get("root-bridge-id")
            rmac = root_mac(rid)
            cost = next((str(c.get("port-cost-mode") or "") for c in _rows(inv, "bridge_cost") if str(c.get("name")) == bname), "")
            bridges.append({
                "device_id": did, "device": label, "bridge": bname, "protocol": mode,
                "region": str(br.get("region-name") or ""), "revision": str(br.get("region-revision") or "0"), "cost_mode": cost,
                "root": _true(m.get("root-bridge")), "root_id": rid,
                "root_device": names.get(owner.get(rmac or "", "")), "root_port": m.get("root-port") or None,
                "root_path_cost": m.get("root-path-cost"), "managed_links": links,
            })
            if mode == "none" and len(links) >= 2:
                warnings.append({"severity": "warning",
                                 "text": f"{label} {bname}: STP vypnuté, ale {len(links)} linky ke spravovaným "
                                         f"zařízením ({', '.join(links)}) – riziko smyčky"})
        for p in _rows(inv, "stp_ports"):
            if _true(p.get("disabled")) or _true(p.get("inactive")):
                continue
            role = str(p.get("role") or "")
            if role in _BLOCKING_ROLES:
                blocked.append({"device_id": did, "device": label, "port": p.get("interface"),
                                "bridge": p.get("bridge"), "role": role})

    warnings.extend(consistency(bridges))
    roots = {}
    for b in bridges:
        if b["protocol"] != "none" and b["root_id"]:
            roots.setdefault(str(b["root_id"]), b)
    for rid, b in roots.items():
        if not b["root_device"]:
            warnings.append({"severity": "warning",
                             "text": f"STP root bridge {rid} není spravované zařízení (vidí ho {b['device']} "
                                     f"{b['bridge']}) – nastav nižší priority na páteřním switchi"})
    if len(roots) > 1:
        warnings.append({"severity": "info",
                         "text": f"v lokalitě je {len(roots)} různých STP root bridge – oddělené L2 sítě, "
                                 "nebo STP neprochází mezi switchi (MSTP regiony, filtrace BPDU)"})
    for b in blocked:
        warnings.append({"severity": "info",
                         "text": f"{b['device']} {b['port']}: zablokováno STP ({b['role']}) – redundantní cesta"})
    return {"bridges": bridges, "blocked": blocked, "warnings": warnings,
            "roots": [{"root_id": rid, "device": b["root_device"]} for rid, b in roots.items()]}


def alerts(tx: Any) -> list[dict]:
    """Nesoulad nastavení STP mezi switchi lokality jako alerty (k bráně lokality, jinak k prvnímu zařízení):
    [{tenant_id, device_id, kind, subject, severity, message}]. Čte jen sekce `bridges` a `bridge_cost`."""
    rows = tx.fetchall(
        """SELECT d.tenant_id, d.site_id, d.id, coalesce(nullif(d.identity, ''), d.serial) AS label, d.role::text AS role,
                  i.section, i.data
           FROM device d JOIN device_inventory i ON i.device_id = d.id AND i.section IN ('bridges', 'bridge_cost')
           WHERE d.state = 'adopted' AND d.site_id IS NOT NULL ORDER BY d.site_id, d.id""")
    sites: dict[str, dict[str, dict]] = {}
    for r in rows:
        dev = sites.setdefault(str(r["site_id"]), {}).setdefault(str(r["id"]), {"row": r, "bridges": [], "bridge_cost": []})
        dev[r["section"]] = r["data"] if isinstance(r["data"], list) else []
    out: list[dict] = []
    for devs in sites.values():
        if len(devs) < 2:
            continue
        bridges = []
        for did, dv in devs.items():
            for br in dv["bridges"]:
                if not isinstance(br, dict) or _true(br.get("disabled")) or not br.get("name"):
                    continue
                cost = next((str(c.get("port-cost-mode") or "") for c in dv["bridge_cost"]
                             if isinstance(c, dict) and str(c.get("name")) == str(br["name"])), "")
                bridges.append({"device": dv["row"]["label"], "protocol": str(br.get("protocol-mode") or "none"),
                                "region": str(br.get("region-name") or ""), "revision": str(br.get("region-revision") or "0"),
                                "cost_mode": cost})
        found = consistency(bridges)
        if not found:
            continue
        anchor = min(devs.values(), key=lambda dv: (dv["row"]["role"] != "gateway", str(dv["row"]["id"])))["row"]
        for w in found:
            out.append({"tenant_id": anchor["tenant_id"], "device_id": anchor["id"], "kind": w["code"], "subject": "STP",
                        "severity": w["severity"], "message": w["text"][0].upper() + w["text"][1:]})
    return out
