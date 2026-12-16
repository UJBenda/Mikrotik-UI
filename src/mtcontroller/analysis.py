"""Inventory analysis: match with the target VLAN model and a migration proposal.

Target model: one bridge with vlan-filtering=yes, tagging in /interface bridge vlan, access ports via pvid, L3 via
VLAN interfaces on the bridge, ingress-filtering on.

Everything is pure (no I/O) – the input is the section dictionary from inventory.collect().
The VLAN migration plan is only a preview (dry-run) so far: the controller cannot run it until we verify it in a
lab on all device types.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from .routeros import q

PHYSICAL_TYPES = {"ether", "wlan", "wifi", "sfp", "sfp-sfpplus", "lte", "ppp-out"}


@dataclass
class Finding:
    code: str
    severity: str  # "error" | "warning" | "info"
    text: str
    objects: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"code": self.code, "severity": self.severity, "text": self.text, "objects": self.objects}


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _enabled(r: dict) -> bool:
    return str(r.get("disabled", "false")).lower() not in ("true", "yes")


def _static(r: dict) -> bool:
    return str(r.get("dynamic", "false")).lower() not in ("true", "yes")


def _split(v: Any) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    return [x for x in str(v or "").split(",") if x]


def _vids(v: Any) -> set[int]:
    out: set[int] = set()
    for part in _split(v):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


@dataclass
class VlanReport:
    status: str  # "conforming" | "simple" | "legacy" | "unknown"
    findings: list[Finding]
    summary: dict

    def as_dict(self) -> dict:
        return {"status": self.status, "findings": [f.as_dict() for f in self.findings], "summary": self.summary}


# findings meaning the VLAN settings contradict each other and traffic does not go where it should – also reported as an alert
CONFLICT_CODES = ("pvid_mismatch", "pvid_tagged", "untagged_multiple", "bridge_not_tagged")


def pvid_findings(bridges: list[dict], ports: list[dict], bvlans: list[dict]) -> list[Finding]:
    """Port PVID against the VLAN table on the bridge (only bridges with vlan-filtering).

    An untagged frame arriving at a port goes into the VLAN by the port's `pvid`; out of the port it goes untagged from
    the VLAN in which the port is listed as untagged in the table. When those two settings differ, traffic goes into one
    VLAN in one direction and into another in the other – the device behind the port does not communicate, or
    communicates in a foreign network.
    Only manually written table rows are taken; a row RouterOS adds by itself by the pvid is fine."""
    out: list[Finding] = []
    for b in bridges:
        name = b.get("name")
        if str(b.get("vlan-filtering", "false")).lower() not in ("true", "yes"):
            continue
        untagged: dict[str, set[int]] = {}
        tagged: dict[str, set[int]] = {}
        for bv in bvlans:
            if bv.get("bridge") != name:
                continue
            vids = _vids(bv.get("vlan-ids"))
            for i in _split(bv.get("untagged")):
                untagged.setdefault(i, set()).update(vids)
            for i in _split(bv.get("tagged")):
                tagged.setdefault(i, set()).update(vids)
        members = [(str(p.get("interface")), p) for p in ports if p.get("bridge") == name] + [(str(name), b)]
        for iface, p in members:
            pv = str(p.get("pvid") or "1")
            if not pv.isdigit() or str(p.get("frame-types") or "") == "admit-only-vlan-tagged":
                continue                                 # a port only for tagged traffic: the pvid is not used
            pvid, un = int(pv), untagged.get(iface, set())
            where = f"{iface} ({name})" if iface != name else f"bridge {name}"
            if un and pvid not in un:
                out.append(Finding("pvid_mismatch", "error",
                                   f"Port má pvid {pvid}, ale v tabulce VLAN na bridge je netagovaný ve VLAN "
                                   f"{', '.join(str(v) for v in sorted(un))} – příchozí provoz jde do VLAN {pvid}, odchozí bez tagu "
                                   f"z VLAN {', '.join(str(v) for v in sorted(un))}. Sjednoť pvid portu s tabulkou.", [where]))
            if len(un) > 1:
                out.append(Finding("untagged_multiple", "warning",
                                   f"Port je netagovaný ve více VLAN najednou ({', '.join(str(v) for v in sorted(un))}) – "
                                   "bez tagu z něj odchází provoz všech, přijímá jen do VLAN podle pvid.", [where]))
            if pvid in tagged.get(iface, set()):
                out.append(Finding("pvid_tagged", "error",
                                   f"Port má pvid {pvid}, ale ve VLAN {pvid} je v tabulce uvedený jako tagovaný – "
                                   "netagované zařízení za portem dostává odpovědi s tagem a nekomunikuje.", [where]))
    return out


def vlan_conflicts(inv: dict) -> list[dict]:
    """VLAN settings contradictions for alerts (stored in the `vlan_check` section at inventory): [{code, text, object}]."""
    return [{"code": x.code, "text": x.text, "object": (x.objects or [""])[0]}
            for x in analyze_vlan(inv).findings if x.code in CONFLICT_CODES]


def analyze_vlan(inv: dict) -> VlanReport:
    if "bridges" not in inv or "interfaces" not in inv:
        return VlanReport("unknown", [Finding("no_data", "info", "Inventura zatím neproběhla.")], {})
    ifaces = {r.get("name"): r for r in _rows(inv, "interfaces")}
    bridges = [b for b in _rows(inv, "bridges") if _enabled(b)]
    bridge_names = {b.get("name") for b in bridges}
    ports = [p for p in _rows(inv, "bridge_ports") if _enabled(p) and _static(p)]
    vlans = [v for v in _rows(inv, "vlans") if _enabled(v)]
    bvlans = [v for v in _rows(inv, "bridge_vlans") if _enabled(v) and _static(v)]
    vlan_names = {v.get("name") for v in vlans}
    f: list[Finding] = []

    used_bridges = {p.get("bridge") for p in ports} | {v.get("interface") for v in vlans if v.get("interface") in bridge_names}
    active_bridges = [b for b in bridges if b.get("name") in used_bridges]
    if len(active_bridges) > 1:
        f.append(Finding("multiple_bridges", "warning",
                         "Více bridgů s porty – cílový model je jeden bridge s vlan-filtering.",
                         sorted(str(b.get("name")) for b in active_bridges)))

    for p in ports:
        if p.get("interface") in bridge_names:
            f.append(Finding("nested_bridge", "error", "Bridge je zapojený jako port jiného bridge.",
                             [f"{p.get('interface')} → {p.get('bridge')}"]))
        if p.get("interface") in vlan_names:
            f.append(Finding("vlan_iface_bridged", "warning",
                             "VLAN rozhraní je portem bridge (starý způsob VLAN přes bridge).",
                             [f"{p.get('interface')} → {p.get('bridge')}"]))

    for v in vlans:
        parent = v.get("interface")
        ptype = (ifaces.get(parent) or {}).get("type")
        if parent not in bridge_names and ptype in PHYSICAL_TYPES:
            in_bridge = any(p.get("interface") == parent for p in ports)
            f.append(Finding("vlan_on_physical", "warning" if in_bridge else "info",
                             "VLAN rozhraní na fyzickém portu" +
                             (", který je zároveň v bridge – VLAN obchází bridge." if in_bridge else "."),
                             [f"{v.get('name')} (vid {v.get('vlan-id')}) na {parent}"]))

    for b in bridges:
        name = b.get("name")
        vf = str(b.get("vlan-filtering", "false")).lower() in ("true", "yes")
        bvl = [v for v in vlans if v.get("interface") == name]
        if not vf and bvl:
            f.append(Finding("bridge_vlan_without_filtering", "warning",
                             "Na bridge jsou VLAN rozhraní, ale vlan-filtering je vypnutý – tagovaný provoz se nefiltruje.",
                             [str(name)]))
        if vf:
            tagged_vids: set[int] = set()
            for bv in bvlans:
                if bv.get("bridge") == name and name in _split(bv.get("tagged")):
                    tagged_vids |= _vids(bv.get("vlan-ids"))
            for v in bvl:
                vid = int(str(v.get("vlan-id") or 0)) if str(v.get("vlan-id") or "").isdigit() else 0
                if vid and vid not in tagged_vids:
                    f.append(Finding("bridge_not_tagged", "error",
                                     f"VLAN {vid} má rozhraní na bridge, ale bridge v ní není tagovaný – L3 v této VLAN nefunguje.",
                                     [f"{v.get('name')} na {name}"]))
            for p in ports:
                if p.get("bridge") == name and str(p.get("ingress-filtering", "true")).lower() in ("false", "no"):
                    # an access port that does not accept tagged frames at all does not need ingress-filtering
                    # (untagged traffic goes into the VLAN by pvid, where the port is always a member) – only a note for consistency
                    access = str(p.get("frame-types") or "") == "admit-only-untagged-and-priority-tagged"
                    f.append(Finding("ingress_filtering_off", "info" if access else "warning",
                                     "Přístupový port bez ingress-filtering – tagované rámce nepřijímá, riziko to není; "
                                     "zapni ho jen kvůli jednotnému nastavení." if access else
                                     "Port bez ingress-filtering – riziko VLAN hoppingu.",
                                     [f"{p.get('interface')} ({name})"]))

    f.extend(pvid_findings(bridges, ports, bvlans))

    legacy_codes = {"multiple_bridges", "nested_bridge", "vlan_iface_bridged", "bridge_vlan_without_filtering"}
    has_vlans = bool(vlans or bvlans)
    if any(x.code in legacy_codes or (x.code == "vlan_on_physical" and x.severity == "warning") for x in f):
        status = "legacy"
    elif not has_vlans:
        status = "simple"
    else:
        status = "conforming"
    if status == "legacy":
        f.append(Finding("hw_offload_note", "info",
                         "Před migrací ověř hardwarový offload: na některých starších čipech přepne "
                         "vlan-filtering provoz na CPU (viz dokumentace MikroTik Bridge Hardware Offloading)."))
    summary = {"bridges": len(active_bridges), "ports": len(ports), "vlan_interfaces": len(vlans),
               "bridge_vlans": len(bvlans)}
    return VlanReport(status, f, summary)


# --- migration proposal (dry-run) --------------------------------------------------------


@dataclass
class MigrationPlan:
    ok: bool
    target_bridge: str
    steps: list[str]
    script: str
    blockers: list[str]
    warnings: list[str]

    def as_dict(self) -> dict:
        return {"ok": self.ok, "target_bridge": self.target_bridge, "steps": self.steps,
                "script": self.script, "blockers": self.blockers, "warnings": self.warnings}


def plan_vlan_migration(inv: dict, target: str | None = None) -> MigrationPlan:
    """Converting the pattern "a bridge per VLAN + VLAN interfaces on the trunk" into one bridge with vlan-filtering.
    More complex setups return blockers (manual solution)."""
    bridges = [b for b in _rows(inv, "bridges") if _enabled(b)]
    bnames = [str(b.get("name")) for b in bridges]
    ports = [p for p in _rows(inv, "bridge_ports") if _enabled(p) and _static(p)]
    vlans = {str(v.get("name")): v for v in _rows(inv, "vlans") if _enabled(v)}
    addrs = [a for a in _rows(inv, "addresses") if _static(a)]
    dhcp = _rows(inv, "dhcp_servers")
    names_in_use = {str(r.get("name")) for r in _rows(inv, "interfaces")}
    blockers: list[str] = []
    warnings: list[str] = []
    if not bridges:
        return MigrationPlan(False, "", [], "", ["Zařízení nemá žádný bridge."], [])

    # target bridge: the given one, or the one without VLAN members (native LAN), or the first
    def members(b: str) -> list[dict]:
        return [p for p in ports if p.get("bridge") == b]

    if target is None:
        native = [b for b in bnames if not any(str(p.get("interface")) in vlans for p in members(b))]
        target = native[0] if native else bnames[0]
    if target not in bnames:
        return MigrationPlan(False, target, [], "", [f"Bridge {target} neexistuje."], [])

    trunk_tags: dict[str, set[int]] = {}   # physical port -> tagged VLANs
    access: dict[str, int] = {}            # port -> pvid
    bridge_vid: dict[str, int] = {}        # original bridge -> VLAN
    remove_vlan_ifaces: list[str] = []
    for b in bnames:
        vmem = [vlans[str(p.get("interface"))] for p in members(b) if str(p.get("interface")) in vlans]
        vids = {int(str(v.get("vlan-id"))) for v in vmem if str(v.get("vlan-id", "")).isdigit()}
        if len(vids) > 1:
            blockers.append(f"Bridge {b} spojuje víc VLAN ({sorted(vids)}) – nutné řešit ručně.")
            continue
        vid = vids.pop() if vids else 1
        if b != target and vid == 1:
            blockers.append(f"Bridge {b} nemá VLAN a není cílový – nejasné, kam ho sloučit.")
            continue
        bridge_vid[b] = vid
        for v in vmem:
            parent = str(v.get("interface"))
            trunk_tags.setdefault(parent, set()).add(vid)
            remove_vlan_ifaces.append(str(v.get("name")))
        for p in members(b):
            iface = str(p.get("interface"))
            if iface in vlans or iface in bnames:
                continue
            if iface in access and access[iface] != vid:
                blockers.append(f"Port {iface} je ve více bridgích.")
            access[iface] = vid
    for v in vlans.values():
        if str(v.get("name")) not in remove_vlan_ifaces and str(v.get("interface")) in bnames:
            continue  # VLAN interface on the bridge (already the target model) – keep
        if str(v.get("name")) not in remove_vlan_ifaces and str(v.get("interface")) not in bnames:
            warnings.append(f"VLAN rozhraní {v.get('name')} na {v.get('interface')} není v žádném bridge – zůstává beze změny.")
    for port in trunk_tags:
        if port in access and access[port] != 1:
            blockers.append(f"Port {port} je trunk i přístupový port jiné VLAN.")
    if blockers:
        return MigrationPlan(False, target, [], "", blockers, warnings)

    steps: list[str] = []
    lines = ["# NAHLED migrace VLAN - vygenerovano controllerem, NESPOUSTET bez kontroly",
             "# Doporuceni: provadet z konzole/MAC-Winboxu, ne pres sit, ktera se prave meni.", "{"]
    vids = sorted({v for v in bridge_vid.values()} | {v for s in trunk_tags.values() for v in s})
    new_vlan_iface: dict[int, str] = {}
    for vid in vids:
        if vid == 1:
            continue
        name = f"vlan{vid}"
        # the new interface is created before the old one is deleted – the name must not collide even with the old one
        while name in names_in_use:
            name += "-br"
        new_vlan_iface[vid] = name
    # 1) ports into the target bridge with pvid
    for iface, vid in sorted(access.items()):
        steps.append(f"Port {iface}: do bridge {target}, pvid {vid}" + (" (trunk)" if iface in trunk_tags else ""))
        lines.append(f"/interface bridge port set [find interface={q(iface)}] bridge={q(target)} pvid={vid}")
    for iface in sorted(trunk_tags):
        if iface not in access:
            steps.append(f"Port {iface}: přidat do bridge {target} jako trunk")
            lines.append(f"/interface bridge port add bridge={q(target)} interface={q(iface)} pvid=1 comment=\"mtc: migrace VLAN\"")
    # 2) VLAN table on the bridge
    for vid in vids:
        if vid == 1:
            continue
        tagged = [target] + sorted(p for p, s in trunk_tags.items() if vid in s)
        untagged = sorted(p for p, v in access.items() if v == vid and p not in trunk_tags)
        steps.append(f"VLAN {vid}: tagged {', '.join(tagged)}" + (f"; untagged {', '.join(untagged)}" if untagged else ""))
        cmd = f"/interface bridge vlan add bridge={q(target)} vlan-ids={vid} tagged={q(','.join(tagged))}"
        if untagged:
            cmd += f" untagged={q(','.join(untagged))}"
        lines.append(cmd + ' comment="mtc: migrace VLAN"')
    # 3) L3: new VLAN interfaces on the bridge, moving addresses and DHCP
    for b, vid in sorted(bridge_vid.items()):
        if b == target:
            continue
        nv = new_vlan_iface[vid]
        steps.append(f"Vytvořit {nv} (vid {vid}) na {target}, přesunout adresy a DHCP z {b}")
        lines.append(f"/interface vlan add name={q(nv)} interface={q(target)} vlan-id={vid} comment=\"mtc: migrace VLAN\"")
        for a in addrs:
            if a.get("interface") == b:
                lines.append(f"/ip address set [find address={q(str(a.get('address')))} interface={q(b)}] interface={q(nv)}")
        for d in dhcp:
            if d.get("interface") == b:
                lines.append(f"/ip dhcp-server set [find name={q(str(d.get('name')))}] interface={q(nv)}")
    # 4) cleaning up old objects
    for v in sorted(set(remove_vlan_ifaces)):
        lines.append(f"/interface bridge port remove [find interface={q(v)}]")
        lines.append(f"/interface vlan remove [find name={q(v)}]")
    for b in sorted(bridge_vid):
        if b != target:
            steps.append(f"Odstranit bridge {b}")
            lines.append(f"/interface bridge remove [find name={q(b)}]")
    # 5) enable filtering at the very end
    steps.append(f"Zapnout vlan-filtering na {target}")
    lines.append(f"/interface bridge set [find name={q(target)}] vlan-filtering=yes")
    lines.append("}")
    warnings.append("Firewall, interface-listy, DHCP relay a další odkazy na odstraněné bridge/VLAN rozhraní "
                    "controller zatím nekontroluje – zkontroluj je ručně.")
    return MigrationPlan(True, target, steps, "\n".join(lines) + "\n", [], warnings)


# --- NTP -----------------------------------------------------------------------------


def ntp_status(inv: dict) -> dict:
    c = inv.get("ntp_client") if isinstance(inv.get("ntp_client"), dict) else {}
    s = inv.get("ntp_server") if isinstance(inv.get("ntp_server"), dict) else {}
    clock = inv.get("clock") if isinstance(inv.get("clock"), dict) else {}
    return {
        "client_enabled": str(c.get("enabled", "false")).lower() in ("true", "yes"),
        "servers": _split(c.get("servers")),
        "status": c.get("status"),
        "server_enabled": str(s.get("enabled", "false")).lower() in ("true", "yes"),
        "timezone": clock.get("time-zone-name"),
    }


def addresses(inv: dict) -> list[ipaddress.IPv4Interface]:
    out = []
    for a in _rows(inv, "addresses"):
        if not _enabled(a):
            continue
        try:
            out.append(ipaddress.ip_interface(str(a.get("address"))))
        except ValueError:
            pass
    return out


def reachable_address(server_inv: dict, client_inv: dict) -> str | None:
    """Server address in the same network as some client address."""
    srv = addresses(server_inv)
    for c in addresses(client_inv):
        for s in srv:
            if s.ip != c.ip and s.ip in c.network and not s.ip.is_loopback:
                return str(s.ip)
    return None
