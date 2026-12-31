"""Target configuration of a managed switch (F5a) from the site intent.

Procedure: device inventory + site intent (+ device exceptions) → model (port roles, VLAN table, management) → either
the whole bootstrap for a clean takeover, or a reconcile (difference against the inventory) for an already managed device.

Model:
- one `bridge` with all ethernet/SFP ports, vlan-filtering, RSTP, ingress-filtering; DHCP snooping only on chips with
  HW support (trusted = uplink);
- management: L3 directly on the bridge, the bridge has pvid = management VLAN (it is its untagged member) – works the
  same for native and tagged mgmt on trunks and for VLAN 1 too;
- trunk = uplink + ports with a managed/infrastructure neighbour: all networks tagged, management natively (pvid) or
  tagged by the intent;
- access port: pvid of the default network (or an exception), only untagged frames, loop protect;
- disabled port: ethernet disabled, outside the bridge.

Port names in the model are the default names (default-name): the takeover goes through a configuration reset, after
which ports have their default names again.

Only pure functions, no DB. Everything into scripts goes through routeros.q().
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
from typing import Any

from . import intent as intentmod
from . import regional
from .routeros import q, q_source

BRIDGE = "bridge"
PHYS_RE = re.compile(r"^(ether|sfp|combo|qsfp)")
HW_SNOOPING = re.compile(r"^(CRS3|CRS5|CCR2116|CCR2216)", re.I)
FT_ACCESS = "admit-only-untagged-and-priority-tagged"
FT_TRUNK_TAGGED = "admit-only-vlan-tagged"
FT_ALL = "admit-all"
BACKUP_NAME = "mtc-takeover"
BOOT_FILE = "mtc-bootstrap.rsc"
MNG = "MNG"                      # the emergency access port: bridge port comment "mtc MNG"
MNG_REASON = "MNG – nouzový přístup"
MGMT_LIST = "mtc-mgmt"           # interface list with the management interface: MAC WinBox is allowed only from it
TAKEOVER_MARK = "mtc-takeover"   # comment of the revert script during the takeover (a mark for the check-in)
REVERT_TICKS = 12                # minutes after the bootstrap starts until the revert from the backup
TAKEOVER_CONFIRM_MINUTES = 15    # the deadline on the controller side (reset + boot + bootstrap)


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _obj(inv: dict, key: str) -> dict:
    v = inv.get(key)
    return v if isinstance(v, dict) else {}


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _members(v: Any) -> list[str]:
    return [x for x in str(v or "").split(",") if x]


def _nat_key(name: str) -> tuple:
    return tuple(int(t) if t.isdigit() else t for t in re.split(r"(\d+)", name))


_PUNCT = str.maketrans({"–": "-", "—": "-", "„": '"', "“": '"', "”": '"', "‚": "'", "‘": "'", "’": "'", "…": "..."})


def ascii_text(v: Any, limit: int = 60) -> str:
    """Text for RouterOS (comment, identity): without diacritics, only printable ASCII."""
    s = str(v or "").translate(_PUNCT)
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    s = re.sub(r"[^\x20-\x7e]", "", s).strip()
    return s[:limit]


# --- porty ------------------------------------------------------------------------------------

def physical_ports(inv: dict) -> list[dict]:
    """[{port: default name, name: current name, comment}] sorted naturally."""
    comments = {str(i.get("name")): i.get("comment") for i in _rows(inv, "interfaces")}
    out = []
    for e in _rows(inv, "ethernet"):
        name = str(e.get("name") or "")
        default = str(e.get("default-name") or name)
        if not PHYS_RE.match(default):
            continue
        out.append({"port": default, "name": name, "comment": comments.get(name)})
    out.sort(key=lambda p: _nat_key(p["port"]))
    return out


def _to_default(inv: dict) -> dict[str, str]:
    return {p["name"]: p["port"] for p in physical_ports(inv)}


def _phys(inv: dict, iface: Any) -> str | None:
    names = _to_default(inv)
    bonds = {str(b.get("name")): _members(b.get("slaves")) for b in _rows(inv, "bonds")}
    for part in re.split(r"[,/]", str(iface or "")):
        if part in names:
            return names[part]
        # bond (LACP): physically it is its members – the uplink is the first of them
        for m in bonds.get(part, []):
            if m in names:
                return names[m]
    return None


# --- klasifikace ------------------------------------------------------------------------------

_TUNNEL_TYPES = {"pppoe-out", "pppoe-in", "l2tp-out", "l2tp-in", "sstp-out", "sstp-in", "ovpn-out", "ovpn-in",
                 "pptp-out", "pptp-in", "wg", "wireguard", "gre", "eoip", "ipip", "vxlan", "lte", "ipsec"}


def classify(inv: dict, role: str = "switch") -> dict:
    """What is on the device and what a clean takeover removes.
    class: factory (defconf/empty), simple (one bridge without VLANs), conforming (one bridge with vlan-filtering),
    custom (router, firewall, tunnels… – only after confirmation)."""
    removed: list[str] = []
    custom: list[str] = []
    addrs = [a for a in _rows(inv, "addresses") if not _true(a.get("dynamic")) and not str(a.get("interface", "")).startswith("mtc")]
    for a in addrs:
        removed.append(f"IP adresa {a.get('address')} na {a.get('interface')}")
    fw = [r for r in _rows(inv, "fw_filter") if not _true(r.get("dynamic")) and not str(r.get("comment") or "").startswith("mtc")]
    nat = [r for r in _rows(inv, "fw_nat") if not _true(r.get("dynamic"))]
    defconf = lambda r: str(r.get("comment") or "").startswith("defconf")  # noqa: E731
    if fw:
        removed.append(f"firewall: {len(fw)} pravidel")
    if nat:
        removed.append(f"NAT: {len(nat)} pravidel")
    srv = [s for s in _rows(inv, "dhcp_servers") if not _true(s.get("disabled"))]
    for s in srv:
        removed.append(f"DHCP server {s.get('name')} na {s.get('interface')}")
    vlans = [v for v in _rows(inv, "vlans")]
    for v in vlans:
        removed.append(f"VLAN rozhraní {v.get('name')} (VLAN {v.get('vlan-id')})")
    bridges = [b for b in _rows(inv, "bridges")]
    if len(bridges) > 1:
        removed.append(f"{len(bridges)} bridge ({', '.join(str(b.get('name')) for b in bridges)}) → jeden")
    tunnels = [i for i in _rows(inv, "interfaces")
               if str(i.get("type")) in _TUNNEL_TYPES and not _true(i.get("dynamic")) and not str(i.get("name", "")).startswith("mtc")]
    for t in tunnels:
        removed.append(f"rozhraní {t.get('name')} ({t.get('type')})")
        custom.append(f"tunel/WAN {t.get('name')}")
    radios = [w for w in _rows(inv, "wifi") if not _true(w.get("disabled"))] + \
             [w for w in _rows(inv, "wireless") if not _true(w.get("disabled"))]
    if radios:
        removed.append(f"Wi-Fi: {len(radios)} rozhraní – " + (
            "rádia převezme CAPsMAN lokality" if role == "ap" else
            "rádia převezme CAPsMAN lokality, jinak se vypnou" if role == "gateway" else "vypne se (role switch)"))
    if any(not defconf(r) for r in fw):
        custom.append("vlastní pravidla firewallu")
    if any(not defconf(r) for r in nat):
        custom.append("vlastní NAT")
    if len(bridges) > 1:
        custom.append("víc bridgů")
    if any(not str(s.get("name") or "").startswith("defconf") for s in srv):
        custom.append("DHCP server")
    if any(str(v.get("name")) not in ("",) for v in vlans) and not (
            len(bridges) == 1 and _true(bridges[0].get("vlan-filtering"))):
        custom.append("VLAN rozhraní mimo vlan-filtering bridge")
    has_defconf = any(defconf(r) for r in fw + nat) or any(str(s.get("name") or "").startswith("defconf") for s in srv)
    defconf_like = all(defconf(r) for r in fw + nat) and all(
        str(a.get("address")) == "192.168.88.1/24" for a in addrs) and not vlans and len(bridges) <= 1 and (
        has_defconf or (not bridges and not addrs))
    if custom:
        cls = "custom"
    elif defconf_like:
        cls = "factory"
    elif len(bridges) == 1 and _true(bridges[0].get("vlan-filtering")):
        cls = "conforming"
    else:
        cls = "simple"
    return {"class": cls, "removed": removed, "custom": custom}


# --- path to management (uplink) -------------------------------------------------------------------

def mgmt_path(inv: dict) -> dict:
    """How the device reaches the gateway (and thus the controller) today: L3 interface, address, gateway, physical uplink
    and whether management is tagged on the uplink.

    Uplink: the port on which the bridge host table sees the gateway MAC (from ARP); when L3 lies directly on a physical
    port, it is that one; otherwise the RSTP root port."""
    out: dict[str, Any] = {"l3": None, "address": None, "gateway": None, "mode": None, "uplink": None,
                           "tagged_vid": None, "how": None, "dns": []}
    dhcp = next((c for c in _rows(inv, "dhcp_client") if not _true(c.get("disabled"))
                 and str(c.get("status") or "") == "bound"), None)
    route = next((r for r in _rows(inv, "routes_default") if _true(r.get("active")) and
                  str(r.get("routing-table") or "main") == "main"), None)
    gw = None
    if route:
        g = str(route.get("immediate-gw") or route.get("gateway") or "")
        gw, _, iface = g.partition("%")
        out["l3"] = iface or None
    if dhcp:
        out["mode"] = "dhcp"
        out["l3"] = out["l3"] or str(dhcp.get("interface"))
        gw = gw or str(dhcp.get("gateway") or "")
        out["address"] = dhcp.get("address")
    try:
        gw_ip = ipaddress.ip_address(gw) if gw else None
    except ValueError:
        gw_ip = None
    out["gateway"] = str(gw_ip) if gw_ip else None
    if not out["mode"] and gw_ip:
        for a in _rows(inv, "addresses"):
            try:
                ipi = ipaddress.ip_interface(str(a.get("address")))
            except ValueError:
                continue
            if gw_ip in ipi.network and not _true(a.get("disabled")):
                out["mode"] = "static"
                out["address"] = str(ipi)
                out["l3"] = out["l3"] or str(a.get("interface"))
                break
    dns = _obj(inv, "dns").get("servers")
    out["dns"] = [d for d in str(dns or "").split(",") if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", d)]
    l3 = out["l3"]
    if not l3:
        return out
    vlans = {str(v.get("name")): v for v in _rows(inv, "vlans")}
    bridges = {str(b.get("name")): b for b in _rows(inv, "bridges")}
    names = _to_default(inv)
    base = l3
    if l3 in vlans:
        vid = str(vlans[l3].get("vlan-id") or "")
        out["tagged_vid"] = int(vid) if vid.isdigit() else None
        base = str(vlans[l3].get("interface") or "")
    if base in names:
        out["uplink"], out["how"] = names[base], "L3 přímo na portu"
        return out
    if base in bridges:
        # untagged mgmt on a bridge with vlan-filtering = the VLAN by the bridge pvid (native on the uplink)
        mac = next((str(a.get("mac-address")).upper() for a in _rows(inv, "arp")
                    if str(a.get("address")) == out["gateway"] and a.get("mac-address")), None)
        if mac:
            for h in _rows(inv, "bridge_hosts"):
                if str(h.get("mac-address") or "").upper() == mac and not _true(h.get("local")):
                    p = _phys(inv, h.get("on-interface"))
                    if p:
                        out["uplink"], out["how"] = p, "MAC brány v tabulce bridge"
                        return out
        for s in _rows(inv, "stp_ports"):
            if str(s.get("role")) == "root-port":
                p = _phys(inv, s.get("interface"))
                if p:
                    out["uplink"], out["how"] = p, "root port RSTP"
                    return out
    return out


# --- port roles and the model -----------------------------------------------------------------------------

def _infra_neighbor(n: dict) -> bool:
    """A neighbour behind which there is another network device (switch, AP): trunk.
    Phones report the bridge capability because of the pass-through port for a PC – not those."""
    platform = str(n.get("platform") or "")
    caps = str(n.get("system-caps-enabled") or n.get("system-caps") or "").lower()
    if "telephone" in caps or "station" in caps:
        return False
    return "mikrotik" in platform.lower() or any(c in caps for c in ("bridge", "wlan-ap", "wlan"))


def build(inv: dict, intent: dict, dev_intent: dict | None = None, *, model_name: str = "",
          identity: str = "", ntp: dict | None = None, role: str = "switch", cap_manager: str | None = None,
          dns: list[str] | None = None, ntp_ctl: bool = False, isolate: list[str] | None = None,
          gateway: dict | None = None, admin_extra: list[str] | None = None, clean: bool = False) -> dict:
    """Model of the target configuration. `blockers` = the takeover/reconcile cannot be done.
    role "ap" = AP + switch: the radios are controlled by the site CAPsMAN (`cap_manager` = its identity).
    role "gateway" (`gateway` = gateway settings, see gwcfg): the WAN port outside the bridge, the gateway routes the site
    networks – the model additionally has the `gw` part.
    `clean` = the model of a takeover (a clean configuration after a reset): what the device has and the intent does not
    (a bond made by hand) would disappear – a blocker, not a warning."""
    is_gw = role == "gateway"
    from .wificfg import supports_wifi

    dev_intent = dev_intent or {}
    blockers: list[str] = []
    warnings: list[str] = []
    cap = None
    if role == "ap":
        from .packages import wifi_status

        sw = supports_wifi(inv)
        ws = wifi_status(inv)
        if sw is None and not ws["installed"]:
            blockers.append("zařízení nemá Wi-Fi rádia – role AP nedává smysl")
        elif not ws["ok"]:
            blockers.append(f"Wi-Fi ovladač: {ws['problem']}" +
                            (f" – v detailu zařízení „Vyměnit Wi-Fi ovladač“ na {ws['fix']['install']}" if ws["fix"] else ""))
        elif sw is False:
            blockers.append("rádia mají jen starý balík wireless – řízený režim umí AP s balíkem wifi "
                            "(wifi-qcom, wifi-qcom-ac); nech roli switch")
        if not cap_manager:
            blockers.append("lokalita nemá CAPsMAN – vyber ho v záměru lokality (Wi-Fi)")
        cap = {"manager": ascii_text(cap_manager, 60) if cap_manager else ""}
    if is_gw and cap_manager and supports_wifi(inv):
        # a gateway with radios (hAP, Chateau…): the radios are controlled by the site CAPsMAN just like for an AP; without support they stay off
        from .packages import wifi_status

        if wifi_status(inv)["ok"]:
            cap = {"manager": ascii_text(cap_manager, 60)}
    ports = physical_ports(inv)
    if not ports:
        blockers.append("inventura neobsahuje žádné ethernet/SFP porty")
    path = mgmt_path(inv)
    uplink = path["uplink"]
    wan_port = None
    if is_gw:
        # a gateway has no uplink: the port to the internet (the entered one, otherwise where the default route goes today) is WAN
        want = str(((gateway or {}).get("wan") or {}).get("port") or "")
        known_now = {p["port"]: p["port"] for p in ports} | {p["name"]: p["port"] for p in ports}
        wan_port = known_now.get(want) if want else uplink
        if want and not wan_port:
            blockers.append(f"WAN port {want} na zařízení není")
        ports = [p for p in ports if p["port"] != wan_port]
        uplink = None
    elif not uplink:
        blockers.append("nepodařilo se zjistit uplink (port k bráně) – zařízení musí mít výchozí routu "
                        "a bránu v ARP; zkus to po další inventuře")
    mg_vid = int(intent["mgmt_vlan"])
    native = bool(intent.get("mgmt_native", True))
    if path["l3"] and uplink and not is_gw:
        if native and path["tagged_vid"] is not None:
            blockers.append(f"zařízení dnes dosahuje brány přes VLAN {path['tagged_vid']} tagovaně, záměr chce "
                            "management bez tagu – po převzetí by se neozvalo")
        if not native and path["tagged_vid"] != mg_vid:
            now = f"VLAN {path['tagged_vid']}" if path["tagged_vid"] else "bez tagu"
            blockers.append(f"zařízení dnes dosahuje brány {now}, záměr chce management tagovaný ve VLAN {mg_vid} "
                            "– po převzetí by se neozvalo")
    vids = [n["vlan_id"] for n in intent["networks"]]
    over = (dev_intent.get("ports") or {})
    names = _to_default(inv)
    # exceptions are stored under the current port names; the model works with the default ones
    over = {names.get(k, k): v for k, v in over.items()}
    # LACP: the members (any, non-adjacent ports too) are replaced in the bridge by one port – the bond
    bonds: list[dict] = []
    in_bond: dict[str, str] = {}
    known = {p["port"] for p in ports}
    dev_bonds = {str(b.get("name")): ([names.get(m, m) for m in _members(b.get("slaves"))], str(b.get("comment") or ""))
                 for b in _rows(inv, "bonds")}
    for b in dev_intent.get("bonds") or []:
        members = [names.get(str(x), str(x)) for x in b.get("ports") or []]
        # the same ports already in a bond on the device under another name → keep its name (never a rename –
        # that is a removal and a new bond, the link drops); the reconcile only marks it with the comment mtc
        same = next((n for n, (ms, _c) in dev_bonds.items() if set(ms) == set(members)), None)
        if same and same != b.get("name") and str(b.get("name")) not in dev_bonds:
            b = {**b, "name": same}
        missing = [m for m in members if m not in known]
        if wan_port and wan_port in members:
            blockers.append(f"LACP {b.get('name')}: {wan_port} je WAN port")
            continue
        if missing:
            blockers.append(f"LACP {b.get('name')}: port {', '.join(missing)} na zařízení není")
            continue
        members.sort(key=_nat_key)
        bonds.append({**b, "ports": members})
        for m in members:
            in_bond[m] = str(b["name"])
    # a bond made by hand (without the comment mtc, not in the intent): neither it nor its members are touched –
    # otherwise its members would be added to the bridge as ordinary ports ("port is already slave")
    for n, (ms, cmt) in sorted(dev_bonds.items()):
        if cmt == "mtc" or any(b["name"] == n for b in bonds):
            continue
        hand = [m for m in ms if m in known and m not in in_bond]
        for m in hand:
            in_bond[m] = n
        if hand and clean:
            blockers.append(f"LACP {n} ({', '.join(hand)}) není v záměru – čistá konfigurace by ho zrušila; "
                            "převezmi ho do záměru (Řízení zařízení), nebo ho zruš ve WinBoxu")
        elif hand:
            warnings.append(f"LACP {n} ({', '.join(hand)}) je ruční – controller ho ani jeho porty nemění")
    # emergency access (MNG): one port that stays an access port in the management network whatever else changes.
    # Switches only – an AP has no spare port and a gateway has its administration zone.
    mng = names.get(str(dev_intent.get("mng_port") or ""), str(dev_intent.get("mng_port") or "")) or None
    if mng and (is_gw or role == "ap"):
        mng = None
    if mng:
        if mng not in known:
            blockers.append(f"MNG port {mng} na zařízení není – vyber jiný (Nouzový přístup)")
        elif mng == uplink:
            blockers.append(f"MNG port {mng} je uplink – vyber jiný (Nouzový přístup)")
        elif mng in in_bond:
            blockers.append(f"MNG port {mng} je členem LACP {in_bond[mng]} – vyber jiný (Nouzový přístup)")
        if mng not in known or mng == uplink or mng in in_bond:
            mng = None
    neighbors: dict[str, str] = {}
    for n in _rows(inv, "neighbors"):
        p = _phys(inv, n.get("interface"))
        if p and _infra_neighbor(n):
            neighbors.setdefault(p, str(n.get("identity") or n.get("board") or n.get("mac-address") or "soused"))
    out_ports: list[dict] = []
    for p in ports:
        port = p["port"]
        if port in in_bond:
            continue
        o = over.get(port) or {}
        if port == uplink:
            mode, reason = "trunk", f"uplink ({path['how']})"
            if o and o.get("mode") != "trunk":
                blockers.append(f"{port} je uplink – nesmí být {o.get('mode')}")
        elif port == mng:
            mode, reason, o = "access", MNG_REASON, {"mode": "access", "vlan": mg_vid}
        elif o:
            mode, reason = o["mode"], "výjimka"
        elif port in neighbors:
            mode, reason = "trunk", f"soused {neighbors[port]}"
        else:
            mode, reason = "access", "výchozí"
        item: dict[str, Any] = {"port": port, "name": p["name"], "mode": mode, "reason": reason,
                                "comment": ascii_text(p["comment"] or (p["name"] if p["name"] != port else ""), 60) or None}
        if mode == "access":
            vid = int(o.get("vlan") or intent["access_vlan"]) if mode == o.get("mode") else int(intent["access_vlan"])
            if vid not in vids:
                blockers.append(f"{port}: VLAN {vid} není v sítích lokality")
            item.update(pvid=vid, frame_types=FT_ACCESS, loop=True)
            if port == mng:
                item.update(mng=True, comment=MNG)
        elif mode == "hybrid" and o.get("native") is False:
            # only the selected VLANs tagged, untagged frames dropped (a server with VLANs keeps its management tagged)
            gone = [v for v in o.get("tagged") or [] if v not in vids]
            if gone:
                warnings.append(f"{port}: tagované VLAN {', '.join(map(str, gone))} už nejsou v sítích lokality – vynechány")
            item.update(pvid=1, tagged=[v for v in o.get("tagged") or [] if v in vids], frame_types=FT_TRUNK_TAGGED,
                        loop=True, tagged_only=True)
        elif mode == "hybrid":
            # custom profile: native VLAN untagged + selected tagged ones (phone + PC, an AP of another brand)
            vid = int(o.get("vlan") or intent["access_vlan"])
            if vid not in vids:
                blockers.append(f"{port}: VLAN {vid} není v sítích lokality")
            gone = [v for v in o.get("tagged") or [] if v not in vids]
            if gone:
                warnings.append(f"{port}: tagované VLAN {', '.join(map(str, gone))} už nejsou v sítích lokality – vynechány")
            item.update(pvid=vid, tagged=[v for v in o.get("tagged") or [] if v in vids and v != vid],
                        frame_types=FT_ALL, loop=True)
        elif mode == "trunk":
            item.update(pvid=mg_vid if native else 1, frame_types=FT_ALL if native else FT_TRUNK_TAGGED, loop=False)
        else:
            item.update(pvid=None, frame_types=None, loop=False)
        item["trusted"] = port == uplink
        out_ports.append(item)
    for b in bonds:
        name, o = str(b["name"]), b
        is_up = uplink in b["ports"]
        mode = "trunk" if is_up else o.get("mode") or "trunk"
        if is_up and (o.get("mode") or "trunk") != "trunk":
            blockers.append(f"LACP {name} obsahuje uplink – musí být trunk")
        item = {"port": name, "name": name, "mode": mode, "reason": "LACP" + (" (uplink)" if is_up else ""),
                "comment": None, "trusted": is_up,
                "bond": {"slaves": b["ports"], "lacp_rate": o.get("lacp_rate") or "30secs",
                         "hash": o.get("hash") or "layer-2-and-3"}}
        if is_up:
            warnings.append(f"LACP {name} je na uplinku – protistrana musí mít LACP taky, jinak se zařízení odpojí "
                            "a změna se za 5 min sama vrátí")
        if mode == "trunk":
            item.update(pvid=mg_vid if native else 1, frame_types=FT_ALL if native else FT_TRUNK_TAGGED, loop=False)
        else:
            vid = int(o.get("vlan") or intent["access_vlan"])
            if vid not in vids:
                blockers.append(f"LACP {name}: VLAN {vid} není v sítích lokality")
            if mode == "access":
                item.update(pvid=vid, frame_types=FT_ACCESS, loop=False)
            elif o.get("native") is False:
                item.update(pvid=1, tagged=[v for v in o.get("tagged") or [] if v in vids], frame_types=FT_TRUNK_TAGGED,
                            loop=False, tagged_only=True)
            else:
                item.update(pvid=vid, tagged=[v for v in o.get("tagged") or [] if v in vids and v != vid],
                            frame_types=FT_ALL, loop=False)
        out_ports.append(item)
    gw_part = None
    if is_gw:
        from . import gwcfg

        gw_part, gb, gwarn = gwcfg.plan(intent, gateway, wan_port, mg_vid, admin_extra)
        blockers += gb
        warnings += gwarn
    l3_vids = {n["vid"] for n in gw_part["nets"]} if gw_part else set()
    vlans = []
    for n in intent["networks"]:
        vid = n["vlan_id"]
        tagged, untagged = [], []
        if vid == mg_vid:
            untagged.append(BRIDGE)
        elif vid in l3_vids:
            # gateway: the network has an address on the vlan<id> interface above the bridge → the bridge is a tagged member
            tagged.append(BRIDGE)
        for it in out_ports:
            if it["mode"] == "trunk":
                (untagged if native and vid == mg_vid else tagged).append(it["port"])
            elif it["mode"] in ("access", "hybrid") and it["pvid"] == vid and not it.get("tagged_only"):
                untagged.append(it["port"])
            elif it["mode"] == "hybrid" and vid in it["tagged"]:
                tagged.append(it["port"])
        vlans.append({"vid": vid, "name": n["name"], "tagged": tagged, "untagged": untagged})
    mnet = intentmod.network(intent, mg_vid) or {}
    dm = (dev_intent.get("mgmt") or {})
    if is_gw:
        mgmt = {"mode": "gateway"}
    elif dm.get("mode") == "static":
        mgmt = {"mode": "static", "address": dm["address"], "gateway": mnet.get("gateway"), "dns": mnet.get("dns") or []}
    elif dm.get("mode") == "dhcp" or path["mode"] != "static":
        mgmt = {"mode": "dhcp"}
    else:
        # a static address today and no exception entered → keep it (otherwise it would disappear without DHCP in the mgmt network)
        mgmt = {"mode": "static", "address": path["address"], "gateway": mnet.get("gateway") or path["gateway"],
                "dns": mnet.get("dns") or path["dns"]}
        warnings.append(f"management zůstane staticky {path['address']} (tak je to dnes)")
    if mgmt["mode"] == "static" and not mgmt.get("gateway"):
        blockers.append("pro statickou adresu managementu chybí brána (doplň ji v síti management)")
    if mgmt["mode"] == "static" and not mgmt.get("dns"):
        warnings.append("statický management bez DNS – doplň DNS v síti management (jinak se nespojí s controllerem)")
    # the gateway is the DHCP server itself – snooping makes no sense on it (it is watched on switches)
    snooping = bool(HW_SNOOPING.match(model_name or "")) and not is_gw
    if not snooping and not is_gw:
        warnings.append("DHCP snooping vynechán: čip nemá HW podporu (běžel by na CPU)")
    if path["mode"] == "dhcp" and mgmt["mode"] == "dhcp":
        warnings.append("management přes DHCP – doporučuji rezervaci adresy na DHCP serveru")
    access_like = [p["port"] for p in out_ports if p["mode"] == "access"]
    if uplink and not access_like and len(out_ports) > 1:
        warnings.append("všechny porty jsou trunky")
    ntp = ntp or {}
    return {
        "bridge": BRIDGE, "ports": out_ports, "vlans": vlans, "uplink": uplink, "role": role, "cap": cap, "mng": mng,
        "mgmt": {"vid": mg_vid, "native": native, **mgmt}, "path": path,
        "snooping": snooping, "identity": ascii_text(identity, 60) or "mtc-switch",
        "timezone": ntp.get("timezone") or "Europe/Prague",
        "ntp": [h for h in (ntp.get("upstream") or regional.ntp_servers()) if re.fullmatch(r"[A-Za-z0-9.-]{1,100}", h)],
        # NTP from the controller and DNS from the administration are kept by the reconcile too (not only the takeover)
        "ntp_ctl": bool(ntp_ctl),
        "dns_servers": [x for x in dns or [] if re.fullmatch(r"[0-9A-Fa-f.:]{2,45}", x)] or None,
        # isolation (local mode): the device itself only to private networks + these addresses (controller, DNS)
        "isolate": sorted({x for x in isolate if re.fullmatch(r"[0-9.]{7,15}", x)}) if isolate is not None else None,
        "gw": gw_part, "blockers": blockers, "warnings": warnings,
    }


def model_sha(model: dict) -> str:
    keep = {k: model.get(k) for k in ("ports", "vlans", "mgmt", "snooping", "identity", "cap")}
    if model.get("gw"):
        keep["gw"] = model["gw"]
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()


# --- bootstrap (clean takeover) ------------------------------------------------------------------

def _port_line(it: dict) -> str:
    c = f" comment={q('mtc ' + it['comment'])}" if it.get("comment") else ' comment="mtc"'
    edge = " edge=yes" if it["mode"] == "access" else ""
    trusted = " trusted=yes" if it.get("trusted") else ""
    return (f"/interface bridge port add bridge={BRIDGE} interface={q(it['port'])} pvid={int(it['pvid'])} "
            f"frame-types={it['frame_types']} ingress-filtering=yes{edge}{trusted}{c}")


def _bond_line(name: str, bond: dict, slaves: list[str]) -> str:
    return (f"/interface bonding add name={q(name)} slaves={q(','.join(slaves))} mode=802.3ad "
            f"lacp-rate={bond['lacp_rate']} transmit-hash-policy={bond['hash']} comment=\"mtc\"")


def mgmt_iface(vid: int) -> str:
    """Name of the management VLAN interface above the bridge (style "vlan")."""
    return f"vlan{int(vid)}-mgmt"


def config_body(model: dict, secrets: dict | None = None) -> str:
    """Bridge, ports, VLAN table, management, system. Assumes a clean configuration.
    `secrets` = secrets the model does not carry (the gateway PPPoE password); without them a mask (preview)."""
    m = model["mgmt"]
    # Switch management in two ways (both are in the MikroTik documentation):
    # "bridge" – the bridge has pvid = management VLAN and is untagged in it, the address is directly on the bridge (takeover into management)
    # "vlan"   – the bridge is tagged in the management VLAN and the address is on /interface vlan above it (Basic VLAN switching;
    # that is how Preparation does it – like manually configured switches)
    vlan_style = m.get("style") == "vlan" and not model.get("gw")
    mif = mgmt_iface(int(m["vid"])) if vlan_style else BRIDGE
    lines = [
        # the gateway has vlan<id> interfaces above the bridge (tagged frames from the CPU port) → the bridge must let tagged ones in too
        f"/interface bridge add name={BRIDGE} vlan-filtering=no protocol-mode=rstp pvid={1 if vlan_style else int(m['vid'])} "
        f"frame-types={FT_TRUNK_TAGGED if vlan_style else FT_ALL if model.get('gw') else FT_ACCESS} ingress-filtering=yes igmp-snooping=no comment=\"mtc\"",
    ]
    for it in model["ports"]:
        if it["mode"] == "off":
            lines.append(f"/interface ethernet set [find default-name={q(it['port'])}] disabled=yes")
            continue
        if it.get("bond"):
            lines.append(_bond_line(it["port"], it["bond"], it["bond"]["slaves"]))
            lines.append(_port_line(it))
            continue
        lines.append(_port_line(it))
        # not every port can do loop protect – an error must not break the whole takeover
        lines.append(f":do {{ /interface ethernet set [find default-name={q(it['port'])}] loop-protect="
                     f"{'on' if it['loop'] else 'off'} }} on-error={{}}")
    for v in model["vlans"]:
        lines.append(f"/interface bridge vlan add bridge={BRIDGE} vlan-ids={int(v['vid'])} "
                     f"tagged={q(','.join(v['tagged']))} untagged={q(','.join(v['untagged']))} "
                     f"comment={q('mtc:v' + str(v['vid']))}")
    if model.get("snooping"):
        lines.append(f":do {{ /interface bridge set {BRIDGE} dhcp-snooping=yes }} on-error={{}}")
    if vlan_style:
        lines.append(f"/interface vlan add name={q(mif)} interface={BRIDGE} vlan-id={int(m['vid'])} comment=\"mtc\"")
    # enable filtering only with the VLAN table done
    lines.append(f"/interface bridge set {BRIDGE} vlan-filtering=yes")
    dns = model.get("dns_servers")
    gw = model.get("gw")
    if gw:
        from . import gwcfg

        lines += gwcfg.config_lines(model, secrets)
    elif m["mode"] == "static":
        lines.append(f"/ip address add address={q(m['address'])} interface={q(mif) if vlan_style else BRIDGE} comment=\"mtc\"")
        lines.append(f"/ip route add dst-address=0.0.0.0/0 gateway={q(m['gateway'])} comment=\"mtc mgmt\"")
        if dns or m.get("dns"):
            lines.append(f"/ip dns set servers={q(','.join(dns or m['dns']))}")
    else:
        # DNS from the administration takes precedence over DNS from DHCP
        lines.append(f"/ip dhcp-client add interface={q(mif) if vlan_style else BRIDGE} use-peer-dns={'no' if dns else 'yes'} use-peer-ntp=no "
                     f"add-default-route=yes comment=\"mtc\" disabled=no")
        if dns:
            lines.append(f"/ip dns set servers={q(','.join(dns))}")
    if model.get("cap"):
        from .wificfg import cap_body

        lines.append(cap_body(model["cap"]["manager"]).rstrip())
    if model.get("isolate") is not None:
        lines += isolate_body(model["isolate"])
    lines += [
        f"/system identity set name={q(model['identity'])}",
        f"/system clock set time-zone-autodetect=no time-zone-name={q(model['timezone'])}",
        f"/system ntp client set enabled=yes servers={q(','.join(model['ntp']))}",
        *([] if gw else ["/ip dns set allow-remote-requests=no"]),
        # turn off unnecessary services; www-ssl (REST for the controller) is set by provisioning
        ':foreach s in={"telnet";"ftp";"www";"api"} do={ :do { /ip service set [find name=$s] disabled=yes } on-error={} }',
        "/tool mac-server set allowed-interface-list=none",
        # MAC WinBox only from the management network (the gateway has its administration zone – gwcfg)
        *([] if gw else mac_winbox_lines(mif)),
    ]
    return "\n".join(lines) + "\n"


def mac_winbox_lines(mif: str) -> list[str]:
    """MAC WinBox only from the management interface (the bridge, or the management VLAN interface above it): the
    emergency way in when the address is wrong. MAC-Telnet stays off. Safe to run repeatedly."""
    return [
        f':if ([:len [/interface list find name={q(MGMT_LIST)}]] = 0) do={{ /interface list add name={q(MGMT_LIST)} comment="mtc" }}',
        f'/interface list member remove [find list={q(MGMT_LIST)} interface!={q(mif)}]',
        f':if ([:len [/interface list member find list={q(MGMT_LIST)} interface={q(mif)}]] = 0) do={{ '
        f'/interface list member add list={q(MGMT_LIST)} interface={q(mif)} comment="mtc" }}',
        f'/tool mac-server mac-winbox set allowed-interface-list={q(MGMT_LIST)}',
    ]


ISO = "mtc isolate"
ISO_PRIVATE = ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"]
ISO_V6 = ["fe80::/10", "ff00::/8", "fd00::/8"]


def isolate_rules(extra: list[str]) -> list[tuple[str, str, str]]:
    """Device output (chain=output): (key, value, action). Does not concern client traffic through the bridge."""
    rules = [("dst-address-type", t, "accept") for t in ("local", "broadcast", "multicast")]
    rules += [("dst-address", n, "accept") for n in ISO_PRIVATE]
    rules += [("dst-address", a, "accept") for a in extra if not _private(a)]
    return rules + [("", "", "drop")]


def _private(a: str) -> bool:
    import ipaddress

    try:
        return any(ipaddress.ip_address(a) in ipaddress.ip_network(n) for n in ISO_PRIVATE)
    except ValueError:
        return False


def _iso_line(k: str, v: str, action: str) -> str:
    m = f" {k}={v}" if k else ""
    return f"/ip firewall filter add chain=output{m} action={action} comment={q(ISO)}"


def isolate_body(extra: list[str]) -> list[str]:
    lines = [_iso_line(*r) for r in isolate_rules(extra)]
    return lines + [_iso_v6()]


def _iso_v6() -> str:
    v6 = "; ".join([f"/ipv6 firewall filter add chain=output dst-address={n} action=accept comment={q(ISO)}" for n in ISO_V6]
                   + [f"/ipv6 firewall filter add chain=output action=drop comment={q(ISO)}"])
    return f":do {{ {v6} }} on-error={{}}"


ISO_REMOVE = [f"/ip firewall filter remove [find comment={q(ISO)}]",
              f":do {{ /ipv6 firewall filter remove [find comment={q(ISO)}] }} on-error={{}}"]


def _revert_source(reverted_url: str, auth_header: str, check_certificate: str, backup_password: str) -> str:
    """Revert from the backup: report to the controller, then `/system backup load` (restart into the original state)."""
    return (f":do {{ :local a [/tool fetch url={q(reverted_url)} http-method=post "
            f"http-header-field={q(auth_header)} output=none check-certificate={check_certificate} as-value] }} on-error={{}}\n"
            ':log warning "mtc: prevzeti nepotvrzeno controllerem - obnovuji puvodni konfiguraci ze zalohy"\n'
            ':local p ""\n'
            ':if ([:len [/file find name="flash" type="directory"]] > 0) do={ :set p "flash/" }\n'
            f"/system backup load name=($p . {q(BACKUP_NAME + '.backup')}) password={q(backup_password)}\n")


# Free space for the takeover: backup (.backup) + bootstrap. On a 16MB flash (hAP ac², cAP ac, older CRS/hEX)
# often only 1–3 MB are free and with a full disk RouterOS writes a truncated file without an error – the revert from the backup
# would then not work. So the controller does not allow the takeover (inventory), the device checks the space again
# before the backup and after writing both files.
TAKEOVER_MIN_FREE = 1024 * 1024       # inventory: at least 1 MiB
DEVICE_MIN_FREE = 512 * 1024          # on the device right before the backup
DEVICE_LEFT_FREE = 64 * 1024          # must remain after writing – otherwise the disk filled up and the files may be incomplete


def free_space(inv: dict) -> int | None:
    """Free disk space on the device in bytes (from the inventory), None when the inventory does not know it."""
    r = inv.get("resource")
    r = r[0] if isinstance(r, list) and r else r
    try:
        return int((r or {}).get("free-hdd-space"))
    except (TypeError, ValueError, AttributeError):
        return None


def space_blocker(inv: dict, need: int = TAKEOVER_MIN_FREE, what: str = "převzetí (záloha a bootstrap)") -> str | None:
    free = free_space(inv)
    if free is None or free >= need:
        return None
    return (f"na zařízení je jen {free / 1048576:.1f} MiB volného místa – {what} potřebuje aspoň "
            f"{need / 1048576:.1f} MiB; smaž na něm staré soubory (Files) a počkej na novou inventuru")


def bootstrap(model: dict, adopt_body: str, checkin_install: str, *, reverted_url: str, auth_header: str,
              check_certificate: str, backup_password: str, secrets: dict | None = None) -> str:
    """Script for `run-after-reset`: first sets up the revert from the backup, then waits for the ports, deploys the
    configuration and sets up management by the controller again (tunnel, account, check-in).

    The revert is set up by the very first commands, outside the main block: if the rest of the script hung, failed on an
    error or the file was truncated, the timer is already running and the backup is restored.

    Revert: a tick every minute; after REVERT_TICKS without confirmation (CONFIRM_BODY deletes the scheduler) the backup
    taken right before the reset is restored."""
    n = len(model["ports"]) + (1 if model.get("gw") else 0)
    tick = (":global mtcConfirmTicks\n"
            ':if ([:typeof $mtcConfirmTicks] != "num") do={ :set mtcConfirmTicks 0 }\n'
            ":set mtcConfirmTicks ($mtcConfirmTicks + 1)\n"
            f":if ($mtcConfirmTicks >= {REVERT_TICKS}) do={{\n"
            "  :set mtcConfirmTicks 0\n"
            '  /system scheduler remove [find name="mtc-confirm"]\n'
            '  /system script run [find name="mtc-revert"]\n'
            "}\n")
    revert = _revert_source(reverted_url, auth_header, check_certificate, backup_password)
    from .routeros import SCRIPT_POLICY

    return f"""# MikroTik controller - prevzeti zarizeni (bootstrap po resetu)
# --- navrat ze zalohy, kdyz controller prevzeti nepotvrdi: prvni prikazy, mimo hlavni blok ---
/system script add name="mtc-revert" policy={SCRIPT_POLICY} comment="{TAKEOVER_MARK}" source={q_source(revert)}
/system script add name="mtc-confirm-tick" policy={SCRIPT_POLICY} comment="mtc" source={q_source(tick)}
:global mtcConfirmTicks 0
# explicitni start (RouterOS 7.24-7.24.4 nespousti scheduler s vychozim startem; startup by cekal na dalsi boot)
/system scheduler add name="mtc-confirm" interval=1m start-date=[/system clock get date] start-time=00:00:00 policy={SCRIPT_POLICY} comment="mtc" on-event="/system script run mtc-confirm-tick"
{{
:local i 0
:while ($i < 90 && [:len [/interface ethernet find]] < {n}) do={{ :delay 1s; :set i ($i + 1) }}
:delay 5s
:log warning "mtc: bootstrap prevzeti zacina"
:local ok true
:do {{
{config_body(model, secrets).rstrip()}
}} on-error={{ :set ok false; :log error "mtc: bootstrap - chyba konfigurace" }}
# --- sprava controllerem (tunel, ucet, certifikat, firewall, check-in) ---
:if ($ok) do={{
:do {{
{adopt_body.rstrip()}
{checkin_install.rstrip()}
}} on-error={{ :set ok false; :log error "mtc: bootstrap - chyba pri obnove spravy" }}
}}
# polovicata konfigurace se nesmi potvrdit: hned zpet do zalohy
:if (!$ok) do={{ /system script run [find name="mtc-revert"] }}
:local p ""
:if ([:len [/file find name="flash" type="directory"]] > 0) do={{ :set p "flash/" }}
/file remove [find name=($p . "{BOOT_FILE}")]
/file remove [find name=($p . "mtc-cmd.rsc")]
:log warning "mtc: bootstrap hotov, ceka na potvrzeni controllerem"
}}
"""


def takeover_body(bootstrap_url: str, auth_header: str, check_certificate: str, backup_password: str) -> str:
    """Command before the reset: backup, downloading the bootstrap, check. The reset is only in takeover_tail
    (after the ack is sent)."""
    return f""":local p ""
:if ([:len [/file find name="flash" type="directory"]] > 0) do={{ :set p "flash/" }}
/file remove [find name=($p . "{BOOT_FILE}")]
/file remove [find name=($p . "{BACKUP_NAME}.backup")]
:delay 1s
:if ([/system resource get free-hdd-space] < {DEVICE_MIN_FREE}) do={{ :error "mtc: malo mista na disku pro zalohu pred prevzetim" }}
/system backup save name=($p . "{BACKUP_NAME}") password={q(backup_password)}
:delay 3s
:if ([:len [/file find name=($p . "{BACKUP_NAME}.backup")]] = 0) do={{ :error "mtc: zaloha pred prevzetim se nevytvorila" }}
/tool fetch url={q(bootstrap_url)} http-method=post http-header-field={q(auth_header)} dst-path=($p . "{BOOT_FILE}") check-certificate={check_certificate}
:delay 2s
:if ([:len [/file find name=($p . "{BOOT_FILE}")]] = 0) do={{ :error "mtc: bootstrap se nestahl" }}
# plny disk = RouterOS umi zapsat uriznuty soubor bez chyby; bez rezervy se reset nespusti
:if ([/system resource get free-hdd-space] < {DEVICE_LEFT_FREE}) do={{
  /file remove [find name=($p . "{BOOT_FILE}")]
  /file remove [find name=($p . "{BACKUP_NAME}.backup")]
  :error "mtc: disk je plny - zaloha nebo bootstrap mohou byt neuplne, prevzeti zruseno"
}}
:global mtcBoot ($p . "{BOOT_FILE}")
:log warning "mtc: zaloha a bootstrap pripraveny, nasleduje reset konfigurace"
"""


TAKEOVER_TAIL = """:global mtcBoot
:if ([:len $mtcBoot] > 0) do={
  :delay 2s
  /system reset-configuration keep-users=yes no-defaults=yes skip-backup=yes run-after-reset=$mtcBoot
}
"""

# takeover confirmation: only when the bootstrap runs on the device (mark) – after a revert from the backup
# the device reports in the old configuration and the confirmation must fail
TAKEOVER_CONFIRM = (f':if ([:len [/system script find name="mtc-revert" comment="{TAKEOVER_MARK}"]] = 0) do={{ '
                    ':error "mtc: prevzeti neni aktivni" }\n'
                    ':global mtcConfirmTicks\n:set mtcConfirmTicks 0\n'
                    '/system scheduler remove [find name="mtc-confirm"]\n'
                    '/system script remove [find name="mtc-confirm-tick"]\n'
                    '/system script remove [find name="mtc-revert"]\n'
                    ':local p ""\n'
                    ':if ([:len [/file find name="flash" type="directory"]] > 0) do={ :set p "flash/" }\n'
                    f'/file remove [find name=($p . "{BACKUP_NAME}.backup")]\n'
                    ':log info "mtc: prevzeti potvrzeno controllerem"\n')


# --- reconciling a managed device with the intent -------------------------------------------------------------

def _vlan_entries(inv: dict) -> dict[int, dict]:
    out = {}
    for v in _rows(inv, "bridge_vlans"):
        if _true(v.get("dynamic")) or str(v.get("bridge")) != BRIDGE:
            continue
        ids = str(v.get("vlan-ids") or "")
        if ids.isdigit():
            out[int(ids)] = v
    return out


def _port_text(e: dict) -> str:
    if e["mode"] == "off":
        return "vypnutý"
    if e["mode"] == "access":
        return f"access VLAN {e['vlan']}"
    if e["mode"] == "hybrid" and e.get("native") is False:
        return f"jen tagované {', '.join(map(str, e['tagged']))}"
    if e["mode"] == "hybrid":
        return f"VLAN {e['vlan']} + tagované {', '.join(map(str, e['tagged']))}"
    return "trunk"


def ports_as_is(inv: dict, intent: dict, model: dict, every: bool = False) -> dict[str, dict]:
    """Ports the model would change only because they have no neighbour and no exception (reason "výchozí") →
    an exception that describes them as they are now: {current port name: {"exception", "now", "model"}}.

    A server with VLANs (Hyper-V, ESXi, Proxmox) does not announce itself by LLDP/MNDP, so without this its trunk would
    become an access port in the default network. Only on a bridge with VLAN filtering (a factory bridge has nothing
    worth keeping); tagged only → hybrid without a native VLAN (exactly these VLANs tagged – a trunk would add the others
    and, with native management, put the management VLAN untagged), untagged + tagged → hybrid, untagged only → access,
    a disabled port → off.
    A state that cannot be expressed in the site networks (pvid outside them) is left out.

    `every`: not only the ports without a neighbour and an exception but every port an exception may describe (a port
    with an exception or a neighbour changed by hand) – all but the uplink, the MNG port and bond members. The caller
    narrows them to the ports the reconcile would really change (`reconcile()["ports"]`)."""
    br = next((b for b in _rows(inv, "bridges") if str(b.get("name")) == BRIDGE), None)
    if not br or not _true(br.get("vlan-filtering")):
        return {}
    vids = {n["vlan_id"] for n in intent["networks"]}
    names = {p["port"]: p["name"] for p in physical_ports(inv)}
    bports = {str(b.get("interface")): b for b in _rows(inv, "bridge_ports")
              if str(b.get("bridge")) == BRIDGE and not _true(b.get("dynamic"))}
    eth = {str(e.get("default-name") or e.get("name")): e for e in _rows(inv, "ethernet")}
    vl = _vlan_entries(inv)
    out: dict[str, dict] = {}
    for it in model["ports"]:
        if it.get("bond") or it.get("mng") or (it.get("reason") != "výchozí" and not every):
            continue
        if str(it.get("reason") or "").startswith("uplink"):
            continue
        port = it["port"]
        cur = names.get(port, port)
        b = bports.get(cur)
        if _true((eth.get(port) or {}).get("disabled")):
            exc: dict = {"mode": "off"}
        elif b is None:
            continue
        else:
            pvid = int(str(b.get("pvid") or "1"))
            ft = str(b.get("frame-types") or FT_ALL)
            tagged = sorted(v for v, ent in vl.items() if v in vids and cur in _members(ent.get("tagged")))
            if ft == FT_TRUNK_TAGGED and tagged:
                exc = {"mode": "hybrid", "native": False, "tagged": tagged}
            elif tagged and pvid in vids:
                exc = {"mode": "hybrid", "vlan": pvid, "tagged": [v for v in tagged if v != pvid]}
            elif not tagged and pvid in vids and ft != FT_TRUNK_TAGGED:
                exc = {"mode": "access", "vlan": pvid}
            else:
                continue
        want = {"mode": it["mode"], "vlan": it.get("pvid")} if it["mode"] == "access" else {"mode": it["mode"]}
        if it["mode"] == "hybrid":
            want = ({"mode": "hybrid", "native": False, "tagged": sorted(it.get("tagged") or [])} if it.get("tagged_only")
                    else {"mode": "hybrid", "vlan": it.get("pvid"), "tagged": sorted(it.get("tagged") or [])})
        if exc == want:
            continue
        out[cur] = {"exception": exc, "now": _port_text(exc),
                    "model": _port_text(want) if it["mode"] in ("access", "hybrid", "off") else it["mode"]}
    return out


def bonds_as_is(inv: dict, intent: dict, model: dict) -> dict[str, dict]:
    """Bonds on the device that the intent does not have (made by hand) → an intent bond that describes them as they are:
    {name: {"bond": {...}, "now": text}}. Same VLAN reading as `ports_as_is`; members under their current names."""
    br = next((b for b in _rows(inv, "bridges") if str(b.get("name")) == BRIDGE), None)
    filtering = bool(br) and _true(br.get("vlan-filtering"))
    vids = {n["vlan_id"] for n in intent.get("networks") or []}
    known = {it["port"] for it in model["ports"] if it.get("bond")}
    bports = {str(b.get("interface")): b for b in _rows(inv, "bridge_ports")
              if str(b.get("bridge")) == BRIDGE and not _true(b.get("dynamic"))}
    vl = _vlan_entries(inv)
    out: dict[str, dict] = {}
    for b in _rows(inv, "bonds"):
        name = str(b.get("name") or "")
        members = _members(b.get("slaves"))
        if not name or name in known or str(b.get("comment") or "") == "mtc" or not 2 <= len(members) <= 8:
            continue
        item: dict[str, Any] = {"name": name, "ports": members,
                                "lacp_rate": str(b.get("lacp-rate") or "30secs"),
                                "hash": str(b.get("transmit-hash-policy") or "layer-2-and-3")}
        bp = bports.get(name)
        if bp is None or not filtering:
            item["mode"] = "trunk"
        else:
            pvid = int(str(bp.get("pvid") or "1"))
            ft = str(bp.get("frame-types") or FT_ALL)
            tagged = sorted(v for v, ent in vl.items() if v in vids and name in _members(ent.get("tagged")))
            if ft == FT_TRUNK_TAGGED and tagged:
                item.update(mode="hybrid", native=False, tagged=tagged)
            elif tagged and pvid in vids:
                item.update(mode="hybrid", vlan=pvid, tagged=[v for v in tagged if v != pvid])
            elif pvid in vids and ft != FT_TRUNK_TAGGED:
                item.update(mode="access", vlan=pvid)
            else:
                item["mode"] = "trunk"
        out[name] = {"bond": item, "now": f"LACP {'+'.join(members)}, " + _port_text(item)}
    return out


def reconcile(inv: dict, model: dict, clients: list[dict] | None = None) -> dict:
    """Difference of the model against the inventory of a managed device → script and revert.

    Changes only what the controller created at the takeover: ports of the `bridge` bridge, VLAN items `mtc:v<vid>`, loop
    protect and disabling ports. `additive` = only tagged VLANs are added (safe even without approval).
    `danger` = the steps that can cut a network device off or everything behind it ({"change", "why"}, see danger.py):
    anything on the uplink, the management network, a port with a switch / AP behind it, LACP, and removing a network
    that has clients right now (`clients` = fresh rows of the client table: port, vlan)."""
    from . import danger as dg

    names = {p["port"]: p["name"] for p in physical_ports(inv)}
    inv_bonds = {str(b.get("name")): b for b in _rows(inv, "bonds")}
    bports = {(str(b.get("interface")) if str(b.get("interface")) in inv_bonds else _phys(inv, b.get("interface"))): b
              for b in _rows(inv, "bridge_ports") if str(b.get("bridge")) == BRIDGE and not _true(b.get("dynamic"))}
    eth = {str(e.get("default-name") or e.get("name")): e for e in _rows(inv, "ethernet")}
    cur_vlans = _vlan_entries(inv)
    to_cur = lambda ms: {names.get(x, x) for x in ms}  # noqa: E731
    apply: list[str] = []
    revert: list[str] = []
    changes: list[str] = []
    additive = True
    danger: list[dict] = []
    touched: set[str] = set()       # ports (current names) whose own setting or VLAN membership would change

    def red(why: str | None) -> None:
        """Marks the change just described as dangerous."""
        if why:
            danger.append({"change": changes[-1], "why": why})

    up = names.get(model.get("uplink") or "", model.get("uplink")) if model.get("uplink") else None
    infra: dict[str, str] = {}
    for n in _rows(inv, "neighbors"):
        np_ = _phys(inv, n.get("interface"))
        if np_ and _infra_neighbor(n):
            infra.setdefault(names.get(np_, np_),
                             str(n.get("identity") or n.get("board") or n.get("mac-address") or "soused"))
    # a bond stands for its members
    up_names = {up} if up else set()
    for bn, b in inv_bonds.items():
        for m in _members(b.get("slaves")):
            if m == up:
                up_names.add(bn)
            if m in infra:
                infra.setdefault(bn, infra[m])
    on_port: dict[tuple[str, int], int] = {}
    in_vlan: dict[int, int] = {}
    for c in clients or []:
        if str(c.get("vlan") or "").isdigit():
            on_port[(str(c.get("port")), int(c["vlan"]))] = on_port.get((str(c.get("port")), int(c["vlan"])), 0) + 1
            in_vlan[int(c["vlan"])] = in_vlan.get(int(c["vlan"]), 0) + 1

    def port_why(pn: str) -> str | None:
        return dg.UPLINK if pn in up_names else dg.behind(infra[pn]) if pn in infra else None

    # LACP: bonds are created and removed before the VLAN table (it refers to them by name).
    # Revert: first the other steps, then restoring removed bonds, the VLAN table, finally removing new bonds.
    rv_vlan: list[str] = []
    rv_restore: list[str] = []
    rv_undo: list[str] = []
    want_bonds = {it["port"]: it for it in model["ports"] if it.get("bond")}
    cur_bonds = {n: b for n, b in inv_bonds.items() if str(b.get("comment") or "") == "mtc"}
    cur_by_name = {str(b.get("interface")): b for b in _rows(inv, "bridge_ports")
                   if str(b.get("bridge")) == BRIDGE and not _true(b.get("dynamic"))}

    def _out_of_bridge(members: list[str]) -> None:
        for m in members:
            cb = cur_by_name.get(m)
            if cb:
                apply.append(f"/interface bridge port remove [find bridge={BRIDGE} interface={q(m)}]")
                rv_undo.append(_port_line({**_cur_item(cb), "port": m}))

    for bname, cb in sorted(cur_bonds.items()):
        if bname in want_bonds:
            continue
        cur_s = _members(cb.get("slaves"))
        old = {"lacp_rate": str(cb.get("lacp-rate") or "30secs"),
               "hash": str(cb.get("transmit-hash-policy") or "layer-2-and-3")}
        if bname in cur_by_name:
            apply.append(f"/interface bridge port remove [find bridge={BRIDGE} interface={q(bname)}]")
            rv_undo.append(_port_line({**_cur_item(cur_by_name[bname]), "port": bname}))
        apply.append(f'/interface bonding remove [find name={q(bname)} comment="mtc"]')
        rv_restore.append(_bond_line(bname, old, cur_s))
        changes.append(f"zrušit LACP {bname} ({', '.join(cur_s)})")
        red(port_why(bname) or dg.LACP)
        additive = False
    for bname, it in want_bonds.items():
        slaves = [names.get(x, x) for x in it["bond"]["slaves"]]
        cb = inv_bonds.get(bname)
        if cb is None:
            _out_of_bridge(slaves)
            apply.append(_bond_line(bname, it["bond"], slaves))
            rv_undo.insert(0, f'/interface bonding remove [find name={q(bname)} comment="mtc"]')
            changes.append(f"LACP {bname}: {' + '.join(slaves)}")
            red(next((port_why(m) for m in slaves if port_why(m)), None) or dg.LACP)
            additive = False
            continue
        cur_s = _members(cb.get("slaves"))
        old = {"lacp_rate": str(cb.get("lacp-rate") or "30secs"),
               "hash": str(cb.get("transmit-hash-policy") or "layer-2-and-3")}
        if str(cb.get("comment") or "") != "mtc":
            # a bond made by hand that is now in the intent: only marked, not created again
            apply.append(f'/interface bonding set [find name={q(bname)}] comment="mtc"')
            rv_restore.append(f"/interface bonding set [find name={q(bname)}] comment={q(str(cb.get('comment') or ''))}")
            changes.append(f"LACP {bname}: převzít do řízení (označit komentářem mtc)")
        if set(cur_s) != set(slaves) or old != {k: it["bond"][k] for k in ("lacp_rate", "hash")}:
            _out_of_bridge([m for m in slaves if m not in cur_s])
            apply.append(f"/interface bonding set [find name={q(bname)}] slaves={q(','.join(slaves))} "
                         f"lacp-rate={it['bond']['lacp_rate']} transmit-hash-policy={it['bond']['hash']}")
            rv_restore.append(f"/interface bonding set [find name={q(bname)}] slaves={q(','.join(cur_s))} "
                              f"lacp-rate={old['lacp_rate']} transmit-hash-policy={old['hash']}")
            changes.append(f"LACP {bname}: {' + '.join(slaves)} (dříve {', '.join(cur_s)})")
            red(port_why(bname) or dg.LACP)
            additive = False
    bond_changed = bool(rv_restore or rv_undo)
    # VLAN table (add/extend first, ports afterwards)
    phys_names = set(names.values()) | {BRIDGE} | set(want_bonds) | set(cur_bonds)
    for v in model["vlans"]:
        vid = v["vid"]
        want_t, want_u = set(v["tagged"]), set(v["untagged"])
        cur = cur_vlans.get(vid)
        # keep members that are not physical ports (radios – held by the mtc-wifi-vlan script on the AP)
        extra_t = [x for x in _members((cur or {}).get("tagged")) if x not in phys_names]
        tag = q(",".join([names.get(x, x) for x in v["tagged"]] + extra_t))
        untag = q(",".join(names.get(x, x) if x != BRIDGE else x for x in v["untagged"]))
        if not cur:
            apply.append(f"/interface bridge vlan add bridge={BRIDGE} vlan-ids={vid} tagged={tag} untagged={untag} "
                         f"comment={q('mtc:v' + str(vid))}")
            rv_vlan.append(f"/interface bridge vlan remove [find bridge={BRIDGE} vlan-ids={vid} dynamic=no]")
            changes.append(f"nová VLAN {vid} ({ascii_text(v['name'], 30)})")
            if want_u - {BRIDGE}:
                additive = False
            continue
        ct = {x for x in _members(cur.get("tagged")) if x in phys_names}
        cu = {x for x in _members(cur.get("untagged")) if x in phys_names}
        if to_cur(want_t) != ct or to_cur(want_u) != cu:
            apply.append(f"/interface bridge vlan set [find bridge={BRIDGE} vlan-ids={vid} dynamic=no] tagged={tag} untagged={untag}")
            rv_vlan.append(f"/interface bridge vlan set [find bridge={BRIDGE} vlan-ids={vid} dynamic=no] "
                           f"tagged={q(','.join(sorted(ct) + extra_t))} untagged={q(','.join(sorted(cu)))}")
            added = to_cur(want_t) - ct
            gone = (ct - to_cur(want_t)) | (cu ^ to_cur(want_u))
            touched.update((added | gone) - {BRIDGE})
            changes.append(f"VLAN {vid}: " + ", ".join(
                ([f"+tag {','.join(sorted(added))}"] if added else []) + ([f"změna {','.join(sorted(gone))}"] if gone else [])))
            if gone:
                additive = False
                # a network taken from the uplink, from a port with a switch / AP behind it, the management network
                # taken from the bridge, or a network with clients on that port right now
                n_cl = sum(on_port.get((x, vid), 0) for x in gone)
                red(next((port_why(x) for x in sorted(gone) if port_why(x)), None)
                    or (dg.MGMT if BRIDGE in gone and str(vid) == str(model["mgmt"]["vid"]) else None)
                    or (dg.clients(n_cl) if n_cl else None))
    # bridge: the management VLAN (the bridge is its untagged member) – before the ports so untagged traffic does not disappear
    br = next((b for b in _rows(inv, "bridges") if str(b.get("name")) == BRIDGE), None)
    want_pvid = str(model["mgmt"]["vid"])
    if br is not None and str(br.get("pvid") or "1") != want_pvid:
        apply.append(f"/interface bridge set {BRIDGE} pvid={want_pvid}")
        revert.append(f"/interface bridge set {BRIDGE} pvid={br.get('pvid') or 1}")
        changes.append(f"management bridge: VLAN {br.get('pvid') or 1} → {want_pvid}")
        red(dg.MGMT)
        additive = False
    if model.get("gw") and br is not None and str(br.get("frame-types") or FT_ALL) != FT_ALL:
        apply.append(f"/interface bridge set {BRIDGE} frame-types={FT_ALL}")
        revert.append(f"/interface bridge set {BRIDGE} frame-types={br.get('frame-types')}")
        changes.append("bridge: pustit tagované rámce (rozhraní VLAN brány)")
        additive = False
    # porty
    for it in model["ports"]:
        port, name = it["port"], names.get(it["port"], it["port"])
        cur = bports.get(port)
        e = eth.get(port) or {}
        if it["mode"] == "off":
            if cur:
                apply.append(f"/interface bridge port remove [find bridge={BRIDGE} interface={q(name)}]")
                revert.append(_port_line({**_cur_item(cur), "port": name}))
                changes.append(f"{name}: vypnout")
                touched.add(name)
                red(port_why(name))
                additive = False
            if not _true(e.get("disabled")):
                apply.append(f"/interface ethernet set [find default-name={q(port)}] disabled=yes")
                revert.append(f"/interface ethernet set [find default-name={q(port)}] disabled=no")
            continue
        if not cur:
            apply.append(_port_line({**it, "port": name}))
            revert.append(f"/interface bridge port remove [find bridge={BRIDGE} interface={q(name)}]")
            changes.append(f"{name}: do bridge ({it['mode']})")
            touched.add(name)
            red(port_why(name))
            additive = False
            if _true(e.get("disabled")):
                apply.insert(0, f"/interface ethernet set [find default-name={q(port)}] disabled=no")
                revert.append(f"/interface ethernet set [find default-name={q(port)}] disabled=yes")
            continue
        diff = []
        if str(cur.get("pvid") or "1") != str(it["pvid"]):
            diff.append(("pvid", str(cur.get("pvid") or "1"), str(it["pvid"])))
        if str(cur.get("frame-types") or FT_ALL) != it["frame_types"]:
            diff.append(("frame-types", str(cur.get("frame-types") or FT_ALL), it["frame_types"]))
        if _true(cur.get("trusted")) != bool(it.get("trusted")):
            diff.append(("trusted", "yes" if _true(cur.get("trusted")) else "no", "yes" if it.get("trusted") else "no"))
        if diff:
            apply.append(f"/interface bridge port set [find bridge={BRIDGE} interface={q(name)}] "
                         + " ".join(f"{k}={new}" for k, _old, new in diff))
            revert.append(f"/interface bridge port set [find bridge={BRIDGE} interface={q(name)}] "
                          + " ".join(f"{k}={old}" for k, old, _new in diff))
            changes.append(f"{name}: " + ", ".join(f"{k} {old} → {new}" for k, old, new in diff))
            touched.add(name)
            # a trunk from an access port with the pvid kept is only an extension
            if any(k != "frame-types" for k, _o, _n in diff) or it["frame_types"] != FT_ALL:
                additive = False
            # the native network or the kind of frames on the uplink / a port with a switch or AP behind it
            if any(k == "pvid" for k, _o, _n in diff) or any(k == "frame-types" and n != FT_ALL for k, _o, n in diff):
                red(port_why(name))
        if it.get("mng") and str(cur.get("comment") or "") != f"mtc {MNG}":
            # the mark people see in WinBox: this port is the emergency way in
            apply.append(f"/interface bridge port set [find bridge={BRIDGE} interface={q(name)}] comment={q('mtc ' + MNG)}")
            revert.append(f"/interface bridge port set [find bridge={BRIDGE} interface={q(name)}] "
                          f"comment={q(str(cur.get('comment') or ''))}")
            if not diff:
                changes.append(f"{name}: označit jako MNG port (nouzový přístup)")
        want_loop = "on" if it["loop"] else "off"
        cur_loop = str(e.get("loop-protect") or "default")
        if e and cur_loop != want_loop and not (cur_loop == "default" and want_loop == "off"):
            apply.append(f"/interface ethernet set [find default-name={q(port)}] loop-protect={want_loop}")
            revert.append(f"/interface ethernet set [find default-name={q(port)}] loop-protect={cur_loop}")
    # unneeded VLANs only at the end (the ports already have the new pvid)
    keep = {v["vid"] for v in model["vlans"]}
    for vid, cur in sorted(cur_vlans.items()):
        if vid not in keep:
            apply.append(f"/interface bridge vlan remove [find bridge={BRIDGE} vlan-ids={vid} dynamic=no]")
            (rv_vlan if bond_changed else revert).append(
                f"/interface bridge vlan add bridge={BRIDGE} vlan-ids={vid} tagged={q(str(cur.get('tagged') or ''))} "
                f"untagged={q(str(cur.get('untagged') or ''))} comment={q('mtc:v' + str(vid))}")
            changes.append(f"odebrat VLAN {vid}")
            mem = set(_members(cur.get("tagged"))) | set(_members(cur.get("untagged")))
            red((dg.MGMT if br is not None and str(br.get("pvid") or "1") == str(vid) else None)
                or (dg.clients(in_vlan[vid]) if in_vlan.get(vid) else None)
                or next((port_why(x) for x in sorted(mem) if port_why(x)), None))
            additive = False
    # management address: DHCP ↔ static (with revert, if it interrupts management)
    a, r, c = _mgmt_diff(inv, model["mgmt"]) if model["mgmt"].get("mode") != "gateway" else ([], [], [])
    c_danger = [{"change": x, "why": dg.MGMT_ADDR} for x in c]
    if model.get("gw"):
        from . import gwcfg

        a, r, c = gwcfg.reconcile(inv, model)
        c_danger = dg.gateway(c)
    if a:
        apply += a
        revert += r
        changes += c
        danger += c_danger
        additive = False
    # MAC WinBox only from the management network, MAC-Telnet off (the gateway: gwcfg). Only with the sections in the
    # inventory (they are collected once an hour) – a missing section is not "all".
    mw, ms = inv.get("mac_winbox"), inv.get("mac_server")
    if not model.get("gw") and isinstance(mw, dict) and mw.get("allowed-interface-list") is not None:
        mif = mgmt_iface(int(model["mgmt"]["vid"]))
        if not any(str(v.get("name")) == mif for v in _rows(inv, "vlans")):
            mif = BRIDGE
        cur_l = str(mw.get("allowed-interface-list"))
        members = {str(x.get("interface")) for x in _rows(inv, "if_list_members") if str(x.get("list")) == MGMT_LIST}
        if cur_l != MGMT_LIST or members != {mif}:
            apply += mac_winbox_lines(mif)
            # the list stays (harmless) – the revert only points MAC WinBox back
            revert.append(f"/tool mac-server mac-winbox set allowed-interface-list={q(cur_l)}")
            changes.append("MAC WinBox jen ze sítě správy")
            additive = False
    if not model.get("gw") and isinstance(ms, dict) and str(ms.get("allowed-interface-list") or "none") != "none":
        apply.append("/tool mac-server set allowed-interface-list=none")
        revert.append(f"/tool mac-server set allowed-interface-list={q(str(ms.get('allowed-interface-list')))}")
        changes.append("MAC-Telnet vypnout")
        additive = False
    # NTP from the controller, DNS from the administration (only when the model carries them – a takeover with controller settings)
    if model.get("ntp_ctl"):
        nc = inv.get("ntp_client") if isinstance(inv.get("ntp_client"), dict) else {}
        cur_s = [x for x in str(nc.get("servers") or "").split(",") if x]
        if nc and (cur_s != model["ntp"] or not _true(nc.get("enabled"))):
            apply.append(f"/system ntp client set enabled=yes servers={q(','.join(model['ntp']))}")
            revert.append(f"/system ntp client set enabled={'yes' if _true(nc.get('enabled')) else 'no'} "
                          f"servers={q(','.join(cur_s))}")
            changes.append(f"NTP → controller ({', '.join(model['ntp'])})")
            additive = False
    if model.get("dns_servers"):
        dn = inv.get("dns") if isinstance(inv.get("dns"), dict) else {}
        cur_d = [x for x in str(dn.get("servers") or "").split(",") if x]
        if dn and cur_d != model["dns_servers"]:
            apply.append(f"/ip dns set servers={q(','.join(model['dns_servers']))}")
            revert.append(f"/ip dns set servers={q(','.join(cur_d))}")
            changes.append(f"DNS → {', '.join(model['dns_servers'])}")
            additive = False
        for dc in _rows(inv, "dhcp_client"):
            if str(dc.get("comment") or "") == "mtc" and _true(dc.get("use-peer-dns")):
                apply.append('/ip dhcp-client set [find comment="mtc"] use-peer-dns=no')
                revert.append('/ip dhcp-client set [find comment="mtc"] use-peer-dns=yes')
                break
    # isolation: the device's own traffic only to private networks, to the controller and DNS (exception = no rules)
    cur_iso = [(("dst-address-type", str(r["dst-address-type"])) if r.get("dst-address-type") else
                ("dst-address", str(r["dst-address"])) if r.get("dst-address") else ("", "")) + (str(r.get("action")),)
               for r in _rows(inv, "fw_filter") if str(r.get("comment") or "") == ISO]
    want_iso = isolate_rules(model["isolate"]) if model.get("isolate") is not None else []
    if model.get("ntp_ctl") and cur_iso != want_iso:  # only a model with controller settings (not an old preview)
        apply += ISO_REMOVE + (isolate_body(model["isolate"]) if want_iso else [])
        # `revert` is reversed at the end – this block has to run in its own order (remove first, the drop rule last)
        revert += (ISO_REMOVE + ([_iso_line(*r) for r in cur_iso] + [_iso_v6()] if cur_iso else []))[::-1]
        changes.append("izolace: zařízení jen na controller a do privátních sítí" if want_iso
                       else "izolace vypnuta (přístup do internetu povolen)")
        additive = False
    # CAP (AP + switch): controlled by the site CAPsMAN
    capcur = inv.get("wifi_cap") if isinstance(inv.get("wifi_cap"), dict) else None
    if capcur is not None:
        want = model.get("cap")
        on = _true(capcur.get("enabled"))
        cur_names = str(capcur.get("caps-man-names") or "")
        from .wificfg import cap_body, radios_need_capsman

        if want and (not on or cur_names != want["manager"] or str(capcur.get("discovery-interfaces") or "") != BRIDGE
                     or not _true(capcur.get("lock-to-caps-man")) or radios_need_capsman(inv)):

            apply.append(cap_body(want["manager"]).rstrip())
            revert.append(f"/interface wifi cap set enabled={'yes' if on else 'no'} caps-man-names={q(cur_names)} "
                          f"discovery-interfaces={q(str(capcur.get('discovery-interfaces') or ''))} "
                          f"lock-to-caps-man={'yes' if _true(capcur.get('lock-to-caps-man')) else 'no'}")
            changes.append(f"CAP → CAPsMAN {want['manager']}")
            additive = False
        elif not want and on:
            apply.append("/interface wifi cap set enabled=no")
            revert.append("/interface wifi cap set enabled=yes")
            changes.append("CAP vypnout (role switch)")
            additive = False
    # revert in the opposite order; the VLAN table only after restoring the bonds it refers to
    revert.reverse()
    revert += rv_restore + rv_vlan[::-1] + rv_undo
    return {"apply": "\n".join(apply) + ("\n" if apply else ""), "revert": "\n".join(revert) + ("\n" if revert else ""),
            "changes": changes, "additive": additive and bool(changes), "danger": danger, "ports": sorted(touched, key=_nat_key),
            "summary": "; ".join(changes[:6]) + (f" (+{len(changes) - 6})" if len(changes) > 6 else "")}


def _mgmt_diff(inv: dict, mgmt: dict) -> tuple[list[str], list[str], list[str]]:
    """Change of the management address on the bridge. The revert is reversed at the end – hence in the revert the order
    "from the last step"."""
    dhcp = [c for c in _rows(inv, "dhcp_client") if str(c.get("interface")) == BRIDGE and not _true(c.get("disabled"))]
    static = [x for x in _rows(inv, "addresses") if str(x.get("interface")) == BRIDGE and not _true(x.get("dynamic"))
              and not _true(x.get("disabled"))]
    route = next((x for x in _rows(inv, "routes_default") if str(x.get("comment") or "") == "mtc mgmt"), None)
    apply: list[str] = []
    undo: list[str] = []      # revert steps in the order they should be carried out
    changes: list[str] = []
    if mgmt.get("mode") == "static":
        addr, gw = mgmt["address"], mgmt.get("gateway")
        if not any(str(x.get("address")) == addr for x in static):
            apply.append(f'/ip address add address={q(addr)} interface={BRIDGE} comment="mtc"')
            undo.append(f"/ip address remove [find address={q(addr)} interface={BRIDGE}]")
            changes.append(f"management: statická adresa {addr}")
        for x in static:
            if str(x.get("address")) != addr:
                apply.append(f"/ip address remove [find address={q(str(x.get('address')))} interface={BRIDGE}]")
                undo.insert(0, f'/ip address add address={q(str(x.get("address")))} interface={BRIDGE} comment="mtc"')
        if gw and (not route or str(route.get("gateway")) != gw):
            if route:
                apply.append(f'/ip route set [find comment="mtc mgmt"] gateway={q(gw)}')
                undo.insert(0, f'/ip route set [find comment="mtc mgmt"] gateway={q(str(route.get("gateway")))}')
            else:
                apply.append(f'/ip route add dst-address=0.0.0.0/0 gateway={q(gw)} comment="mtc mgmt"')
                undo.insert(0, '/ip route remove [find comment="mtc mgmt"]')
        if mgmt.get("dns"):
            apply.append(f"/ip dns set servers={q(','.join(mgmt['dns']))}")
        if dhcp:
            apply.append(f"/ip dhcp-client remove [find interface={BRIDGE}]")
            undo.insert(0, f'/ip dhcp-client add interface={BRIDGE} use-peer-dns=yes add-default-route=yes comment="mtc" disabled=no')
            changes.append("management: DHCP klient pryč")
    else:
        if not dhcp:
            apply.append(f'/ip dhcp-client add interface={BRIDGE} use-peer-dns=yes add-default-route=yes comment="mtc" disabled=no')
            undo.append(f"/ip dhcp-client remove [find interface={BRIDGE}]")
            changes.append("management: DHCP")
            for x in static:
                apply.append(f"/ip address remove [find address={q(str(x.get('address')))} interface={BRIDGE}]")
                undo.insert(0, f'/ip address add address={q(str(x.get("address")))} interface={BRIDGE} comment="mtc"')
            if route:
                apply.append('/ip route remove [find comment="mtc mgmt"]')
                undo.insert(0, f'/ip route add dst-address=0.0.0.0/0 gateway={q(str(route.get("gateway")))} comment="mtc mgmt"')
    # reconcile() reverses the revert at the end – we insert in the opposite order to how it should be carried out
    return apply, list(reversed(undo)), changes


def _cur_item(b: dict) -> dict:
    return {"pvid": int(str(b.get("pvid") or "1")), "frame_types": str(b.get("frame-types") or FT_ALL),
            "mode": "trunk", "trusted": _true(b.get("trusted")), "comment": None}


def basis(inv: dict) -> str:
    """Fingerprint of the parts the reconcile changes (the plan expires when they change)."""
    keep = {
        "bridge_ports": sorted(([str(b.get(k)) for k in ("bridge", "interface", "pvid", "frame-types", "trusted", "disabled")]
                                for b in _rows(inv, "bridge_ports") if not _true(b.get("dynamic"))), key=str),
        "bridge_vlans": sorted(([str(v.get(k)) for k in ("bridge", "vlan-ids", "tagged", "untagged", "disabled")]
                                for v in _rows(inv, "bridge_vlans") if not _true(v.get("dynamic"))), key=str),
        "ethernet": sorted(([str(e.get(k)) for k in ("default-name", "name", "loop-protect", "disabled")]
                            for e in _rows(inv, "ethernet")), key=str),
        "bonds": sorted(([str(b.get(k)) for k in ("name", "slaves", "lacp-rate", "transmit-hash-policy", "comment")]
                         for b in _rows(inv, "bonds")), key=str),
        "ntp": str((inv.get("ntp_client") or {}).get("servers") if isinstance(inv.get("ntp_client"), dict) else ""),
        "dns": str((inv.get("dns") or {}).get("servers") if isinstance(inv.get("dns"), dict) else ""),
    }
    # the controller's static records (dnsrec) – only when the gateway reports them (otherwise the fingerprint of older plans does not change)
    mine = sorted(([str(r.get(k)) for k in ("name", "type", "address", "cname", "disabled")]
                   for r in _rows(inv, "dns_static") if str(r.get("comment") or "") == "mtc-dns"), key=str)
    if mine:
        keep["dns_static"] = mine
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()
