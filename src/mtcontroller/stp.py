"""Site STP/RSTP/MSTP (read-only): root bridge, port roles, loop risks.

Source: the inventory – /interface/bridge (protocol-mode), /interface/bridge/monitor once (root-bridge,
root-bridge-id, root-port), /interface/bridge/port (role, forwarding) and neighbours (MNDP/LLDP) for recognizing
links between managed devices.

Tree health: the `topology-changes` counter from the bridge monitor. Every topology change means switches flush
learned MAC addresses and traffic is flooded to all ports for a while – in a calm network the counter stands still.
When the inventory is stored, ten-minute sums over the last 24 hours are composed from the counter increment
(section `stp_health`).
"""

from __future__ import annotations

import re
import time
from typing import Any

from .clients import uplink_ports

_BLOCKING_ROLES = {"alternate-port", "backup-port"}
_MAC = re.compile(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")

TC_BUCKET_S = 600           # width of one topology change sum
TC_KEEP_S = 86400           # how long the sums are kept
TC_GAP_S = 3600             # a longer gap between inventories: the increment cannot be assigned to a time, only a new baseline is taken
TC_WARN_HOUR = 6            # topology changes per hour: warning
TC_CRIT_HOUR = 60           # … critical (the tree rebuilds itself every minute on average)


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def root_mac(root_id: Any) -> str | None:
    """"0x8000.48:A9:8A:12:34:56" / "8000.48:A9:..." → "48:A9:8A:12:34:56"."""
    m = _MAC.search(str(root_id or ""))
    return m.group(1).upper() if m else None


def _int(v: Any) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def health(prev: Any, data: dict, now: float) -> dict:
    """New contents of the `stp_health` section from the previous one and the fresh inventory (pure function).

    {"bridges": {name: {"n": counter, "at": time, "last_s": seconds since the last change, "b": {ten-minute slot: increment}}},
    "ports": {interface: {"n": counter, "at": time, "d": increment since the last read, "span": over how many seconds}}}
    A counter lower than last time = device restart; the increment is then the whole new counter."""
    from .wlink import parse_duration

    prev = prev if isinstance(prev, dict) else {}
    old_b = prev.get("bridges") if isinstance(prev.get("bridges"), dict) else {}
    old_p = prev.get("ports") if isinstance(prev.get("ports"), dict) else {}
    out: dict = {"bridges": {}, "ports": old_p}
    key = str(int(now // TC_BUCKET_S))
    for b in _rows(data, "stp_bridges"):
        n, name = _int(b.get("topology-changes")), str(b.get("name") or "")
        if n is None or not name:
            continue
        old = old_b.get(name) if isinstance(old_b.get(name), dict) else {}
        buckets = {k: v for k, v in (old.get("b") or {}).items()
                   if str(k).isdigit() and (int(k) + 1) * TC_BUCKET_S > now - TC_KEEP_S}
        was = _int(old.get("n"))
        if was is not None and now - (old.get("at") or 0) <= TC_GAP_S:
            d = n - was if n >= was else n
            if d > 0:
                buckets[key] = int(buckets.get(key) or 0) + d
        out["bridges"][name] = {"n": n, "at": int(now), "last_s": parse_duration(b.get("last-topology-change")), "b": buckets}
    if "stp_port_monitor" in data:
        ports: dict = {}
        for p in _rows(data, "stp_port_monitor"):
            n, iface = _int(p.get("topology-changes")), str(p.get("interface") or "")
            if n is None or not iface:
                continue
            old = old_p.get(iface) if isinstance(old_p.get(iface), dict) else {}
            was, span = _int(old.get("n")), int(now - (old.get("at") or 0))
            ok = was is not None and 0 < span <= 3 * TC_GAP_S
            ports[iface] = {"n": n, "at": int(now), "d": (n - was if n >= was else n) if ok else None, "span": span if ok else None}
        out["ports"] = ports
    return out


def tc_stats(h: Any, bridge: str, now: float) -> dict:
    """Topology changes of one bridge: {tc_total, tc_hour, tc_day, tc_last_s}; all None without data."""
    b = ((h or {}).get("bridges") or {}).get(bridge) if isinstance(h, dict) else None
    if not isinstance(b, dict) or now - (b.get("at") or 0) > TC_KEEP_S:
        return {"tc_total": None, "tc_hour": None, "tc_day": None, "tc_last_s": None}
    hour = day = 0
    for k, v in (b.get("b") or {}).items():
        end = (int(k) + 1) * TC_BUCKET_S
        if end > now - TC_KEEP_S:
            day += int(v)
        if end > now - 3600:
            hour += int(v)
    last = b.get("last_s")
    return {"tc_total": b.get("n"), "tc_hour": hour, "tc_day": day,
            "tc_last_s": int(last + max(0, now - b["at"])) if isinstance(last, (int, float)) else None}


def top_port(h: Any) -> dict | None:
    """The port through which most topology changes came since the last read: {port, d, span}."""
    ports = (h or {}).get("ports") if isinstance(h, dict) else None
    best = None
    for iface, p in (ports or {}).items() if isinstance(ports, dict) else []:
        if isinstance(p, dict) and (p.get("d") or 0) > 0 and (best is None or p["d"] > best["d"]):
            best = {"port": iface, "d": int(p["d"]), "span": p.get("span")}
    return best


def flapping(rows: list[dict]) -> list[dict]:
    """A tree that keeps rebuilding. rows: [{device, bridge, tc_hour, tc_port}] → no or one warning per site (every
    switch of the tree sees and counts a topology change, so several report it at once)."""
    bad = sorted((r for r in rows if (r.get("tc_hour") or 0) >= TC_WARN_HOUR), key=lambda r: (-r["tc_hour"], r["device"]))
    if not bad:
        return []
    parts = []
    for r in bad[:4]:
        p = r.get("tc_port")
        parts.append(f"{r['device']} {r['bridge']} {r['tc_hour']}×" + (f", nejvíc portem {p['port']}" if p else ""))
    more = f" a další {len(bad) - 4}" if len(bad) > 4 else ""
    return [{"severity": "critical" if bad[0]["tc_hour"] >= TC_CRIT_HOUR else "warning", "code": "stp_flapping",
             "text": f"topologie STP se pořád přestavuje – změn za poslední hodinu: {'; '.join(parts)}{more}. Při každé změně "
                     "switche zahodí naučené MAC adresy a provoz se chvíli rozesílá na všechny porty"}]


def _groups(bridges: list[dict], key: str) -> str:
    """'mstp: sw1, sw2 · rstp: sw3' – who has which value (empty = "not set")."""
    by: dict[str, list[str]] = {}
    for b in bridges:
        by.setdefault(b[key] or "nenastaveno", []).append(b["device"])
    return " · ".join(f"{v}: {', '.join(sorted(set(n)))}" for v, n in sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0])))


def consistency(bridges: list[dict]) -> list[dict]:
    """STP settings that must be the same on all site switches, otherwise the tree falls apart or computes wrongly.

    - protocol: MSTP and RSTP talk to each other only across a region boundary (each RSTP switch is its own region),
    - MSTP region: both the name and the revision must match; a switch with another (or empty) name is a foreign region
      for the others, its instances (MSTI) do not connect and port blocking then does not match the intent,
    - port cost method (short / long): when mixed, path costs come out in different orders of magnitude and the root
      port and the blocked port are chosen differently than if the costs were comparable."""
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


def site_stp(devices: list[dict], invs: dict[str, dict], now: float | None = None) -> dict:
    now = time.time() if now is None else now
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
                **tc_stats(inv.get("stp_health"), bname, now), "tc_port": top_port(inv.get("stp_health")),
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

    warnings.extend(flapping(bridges))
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


def alerts(tx: Any, now: float | None = None) -> list[dict]:
    """STP settings mismatch between site switches and a tree that keeps rebuilding, as alerts (on the site gateway,
    otherwise on the first device): [{tenant_id, device_id, kind, subject, severity, message}].
    Reads only the sections `bridges`, `bridge_cost` and `stp_health`."""
    now = time.time() if now is None else now
    rows = tx.fetchall(
        """SELECT d.tenant_id, d.site_id, d.id, coalesce(nullif(d.identity, ''), d.serial) AS label, d.role::text AS role,
                  i.section, i.data
           FROM device d JOIN device_inventory i ON i.device_id = d.id AND i.section IN ('bridges', 'bridge_cost', 'stp_health')
           WHERE d.state = 'adopted' AND d.site_id IS NOT NULL ORDER BY d.site_id, d.id""")
    sites: dict[str, dict[str, dict]] = {}
    for r in rows:
        dev = sites.setdefault(str(r["site_id"]), {}).setdefault(
            str(r["id"]), {"row": r, "bridges": [], "bridge_cost": [], "stp_health": {}})
        if r["section"] == "stp_health":
            dev["stp_health"] = r["data"] if isinstance(r["data"], dict) else {}
        else:
            dev[r["section"]] = r["data"] if isinstance(r["data"], list) else []
    out: list[dict] = []
    for devs in sites.values():
        bridges = []
        for did, dv in devs.items():
            for br in dv["bridges"]:
                if not isinstance(br, dict) or _true(br.get("disabled")) or not br.get("name"):
                    continue
                cost = next((str(c.get("port-cost-mode") or "") for c in dv["bridge_cost"]
                             if isinstance(c, dict) and str(c.get("name")) == str(br["name"])), "")
                bridges.append({"device": dv["row"]["label"], "bridge": str(br["name"]),
                                "protocol": str(br.get("protocol-mode") or "none"),
                                "region": str(br.get("region-name") or ""), "revision": str(br.get("region-revision") or "0"),
                                "cost_mode": cost, **tc_stats(dv["stp_health"], str(br["name"]), now),
                                "tc_port": top_port(dv["stp_health"])})
        found = flapping(bridges) + (consistency(bridges) if len(devs) >= 2 else [])
        if not found:
            continue
        anchor = min(devs.values(), key=lambda dv: (dv["row"]["role"] != "gateway", str(dv["row"]["id"])))["row"]
        for w in found:
            out.append({"tenant_id": anchor["tenant_id"], "device_id": anchor["id"], "kind": w["code"], "subject": "STP",
                        "severity": w["severity"], "message": w["text"][0].upper() + w["text"][1:]})
    return out
