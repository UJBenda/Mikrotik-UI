"""Managed gateway (gateway mode, step 1): WAN, L3 of the site networks, DHCP, NAT and a basic zone firewall.

The gateway is a managed device like a switch (the same takeover with backup and revert, the same bridge with VLAN
filtering), only additionally:

- the WAN port is not in the bridge; internet via DHCP, a static address or PPPoE (optionally in a VLAN),
- every site network with a subnet has an address on the gateway (the management network directly on the bridge,
  the others on the `vlan<id>` interface), a DHCP server and DNS,
- zones by network purpose (MGMT, LAN, GUEST, IOT, CAM, VOIP, OTHER) + WAN; default policies: every zone to the
  internet, MGMT and LAN also to the other networks, the rest not between each other (fwmatrix),
- masquerade on WAN.

The model does not carry the PPPoE password (the model is stored in the plan) – it is filled in only when the bootstrap
is issued.
Naming: network address/pool/DHCP server `mtc-v<id>`, interface `vlan<id>`, WAN objects `mtc WAN` / `wan-vlan` /
`pppoe-wan`.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from . import fwmatrix
from .translate import _T
from .routeros import q

BRIDGE = "bridge"
WAN_ZONE = "WAN"
WAN_MODES = ("dhcp", "static", "pppoe")
WAN_VLAN_IF = "wan-vlan"
PPPOE_IF = "pppoe-wan"
SECRET_MASK = "********"
ZONE_OF = {"mgmt": "MGMT", "lan": "LAN", "hoste": "GUEST", "iot": "IOT", "kamery": "CAM", "voip": "VOIP", "jine": "OTHER"}
# zones that may go to all other internal networks
TRUSTED = ("MGMT", "LAN")
LEASE_RE = re.compile(r"^\d{1,3}[mhd]$")
LEASE_DEFAULT = {"GUEST": "2h"}
USER_RE = re.compile(r"^[\x21-\x7e]{1,64}$")
FW_PREFIX = "mtc-fw: "


class GatewayError(ValueError):
    pass


def _ip(v: Any, what: str) -> str:
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except ValueError:
        raise GatewayError(f"{what}: neplatná IPv4 adresa") from None


def validate(data: dict, old: dict | None = None) -> dict:
    """Gateway settings from the UI → stored form (without the password; that goes into the device secret)."""
    old = old or {}
    w = data.get("wan") or {}
    mode = str(w.get("mode") or "dhcp")
    if mode not in WAN_MODES:
        raise GatewayError("WAN: režim dhcp, static nebo pppoe")
    wan: dict[str, Any] = {"port": str(w.get("port") or "").strip()[:32] or None, "mode": mode, "vlan": None}
    if w.get("vlan") not in (None, "", 0, "0"):
        try:
            vid = int(w["vlan"])
        except (TypeError, ValueError):
            raise GatewayError("WAN: VLAN je číslo 2–4094") from None
        if not 2 <= vid <= 4094:
            raise GatewayError("WAN: VLAN je číslo 2–4094")
        wan["vlan"] = vid
    if mode == "static":
        try:
            addr = ipaddress.IPv4Interface(str(w.get("address") or "").strip())
        except ValueError:
            raise GatewayError("WAN: adresa ve tvaru 203.0.113.10/24") from None
        gw = _ip(w.get("gateway"), "WAN brána")
        dns = [_ip(x, "WAN DNS") for x in (w.get("dns") or []) if str(x).strip()][:3]
        if not dns:
            raise GatewayError("WAN: u statické adresy zadej aspoň jeden DNS server")
        wan.update(address=str(addr), gateway=gw, dns=dns)
    if mode == "pppoe":
        user = str(w.get("user") or "").strip()
        if not USER_RE.match(user):
            raise GatewayError("WAN: jméno PPPoE (bez mezer a diakritiky, max 64 znaků)")
        wan["user"] = user
    dhcp: dict[str, dict] = {}
    for vid, o in (data.get("dhcp") or {}).items():
        if not str(vid).isdigit() or not isinstance(o, dict):
            continue
        item: dict[str, Any] = {"enabled": bool(o.get("enabled", True))}
        if o.get("ipv6") is False:
            item["ipv6"] = False          # a network without IPv6 (default: IPv6 from the gateway network when it is on)
        if o.get("start") or o.get("end"):
            a, b = ipaddress.IPv4Address(_ip(o.get("start"), f"DHCP VLAN {vid} od")), \
                ipaddress.IPv4Address(_ip(o.get("end"), f"DHCP VLAN {vid} do"))
            if a > b:
                raise GatewayError(f"DHCP VLAN {vid}: začátek rozsahu je za koncem")
            item.update(start=str(a), end=str(b))
        if o.get("lease"):
            if not LEASE_RE.match(str(o["lease"])):
                raise GatewayError(f"DHCP VLAN {vid}: doba zápůjčky např. 30m, 8h, 1d")
            item["lease"] = str(o["lease"])
        dhcp[str(int(vid))] = item
    # zone policies are stored separately (set_policy) – the WAN/DHCP form must not delete them
    out = {"device_id": old.get("device_id"), "wan": wan, "dhcp": dhcp, "policy": dict(old.get("policy") or {})}
    # IPv6 (ipv6gw.py): from the form, otherwise unchanged; without the key = the controller does not manage IPv6 on the gateway
    from . import ipv6gw

    v6 = data.get("ipv6") if "ipv6" in data else old.get("ipv6")
    if v6 is not None:
        try:
            out["ipv6"] = ipv6gw.validate(v6)
        except ipv6gw.Ipv6Error as e:
            raise GatewayError(str(e)) from None
    return out


def policy_key(src: str, dst: str) -> str:
    return f"{src}>{dst}"


def default_policies(zones: dict[str, list[str]]) -> dict[tuple[str, str], str]:
    """Default gateway matrix: every zone to the internet, MGMT and LAN also to the other internal zones, the rest denied."""
    inner = [z for z in zones if z != WAN_ZONE]
    out = {}
    for s in inner:
        for d in zones:
            if d == s:
                continue
            out[(s, d)] = "accept" if d == WAN_ZONE or s in TRUSTED else "drop"
    return out


def set_cell(gw: dict, src: str, dst: str, cell: dict | None) -> dict:
    """Gateway settings with an edited matrix cell (None = reset to default). Cells from WAN are not set here –
    connections from outside go only via port forwarding."""
    if not fwmatrix.ZONE_RE.match(src) or not fwmatrix.ZONE_RE.match(dst) or src == dst:
        raise GatewayError("neplatná dvojice zón")
    if src == WAN_ZONE:
        raise GatewayError("spojení z internetu se povolují přesměrováním portů, ne v matici")
    pol = dict(gw.get("policy") or {})
    if cell is None:
        pol.pop(policy_key(src, dst), None)
    else:
        try:
            pol[policy_key(src, dst)] = fwmatrix.clean_cell(cell)
        except fwmatrix.MatrixError as e:
            raise GatewayError(str(e)) from None
    return {**gw, "policy": pol}


def _ranges(net: ipaddress.IPv4Network, gw: ipaddress.IPv4Address, o: dict) -> str | None:
    """DHCP range: the entered one, otherwise the upper part of the network (for a /24 from .100); the gateway address is skipped."""
    hosts = net.num_addresses - 2
    if hosts < 4:
        return None
    if o.get("start") and o.get("end"):
        a, b = ipaddress.IPv4Address(o["start"]), ipaddress.IPv4Address(o["end"])
        if a not in net or b not in net:
            raise GatewayError(f"rozsah DHCP {a}–{b} neleží v síti {net}")
    else:
        skip = 99 if hosts >= 200 else (hosts // 4 if hosts >= 16 else 1)
        a, b = net.network_address + 1 + skip, net.broadcast_address - 1
    a, b = max(a, net.network_address + 1), min(b, net.broadcast_address - 1)
    if a <= gw <= b:
        parts = [(a, gw - 1), (gw + 1, b)]
    else:
        parts = [(a, b)]
    return ",".join(f"{x}-{y}" for x, y in parts if x <= y) or None


def plan(intent: dict, gw: dict | None, wan_port: str | None, mg_vid: int,
         extra_admin: list[str] | None = None) -> tuple[dict, list[str], list[str]]:
    """The `gw` part of the model + blockers + warnings."""
    gw = gw or {}
    blockers: list[str] = []
    warnings: list[str] = []
    w = dict(gw.get("wan") or {"mode": "dhcp", "vlan": None})
    w["port"] = wan_port
    w["configured"] = bool(gw.get("device_id"))
    if not wan_port:
        blockers.append("brána: vyber WAN port (Nastavení brány)")
    l3 = wan_port or ""
    wan_ifs = [l3] if l3 else []
    if w.get("vlan"):
        l3 = WAN_VLAN_IF
        wan_ifs.append(l3)
    if w.get("mode") == "pppoe":
        l3 = PPPOE_IF
        wan_ifs.append(l3)
    w["iface"] = l3
    nets: list[dict] = []
    zones: dict[str, list[str]] = {WAN_ZONE: wan_ifs}
    seen: list[ipaddress.IPv4Network] = []
    for n in intent["networks"]:
        vid = int(n["vlan_id"])
        if not n.get("subnet"):
            warnings.append(f"síť {n['name']} (VLAN {vid}) nemá podsíť – brána ji nebude směrovat ani jí dávat DHCP")
            continue
        try:
            net = ipaddress.IPv4Network(str(n["subnet"]), strict=False)
        except ValueError:
            blockers.append(f"síť {n['name']}: neplatná podsíť {n['subnet']}")
            continue
        if any(net.overlaps(s) for s in seen):
            blockers.append(f"síť {n['name']}: podsíť {net} se překrývá s jinou sítí lokality")
            continue
        seen.append(net)
        try:
            addr = ipaddress.IPv4Address(str(n["gateway"])) if n.get("gateway") else net.network_address + 1
        except ValueError:
            addr = None
        if addr is None or addr not in net or addr in (net.network_address, net.broadcast_address):
            blockers.append(f"síť {n['name']}: brána {n.get('gateway')} neleží v podsíti {net}")
            continue
        zone = ZONE_OF.get(str(n.get("purpose") or "lan"), "OTHER")
        iface = BRIDGE if vid == mg_vid else f"vlan{vid}"
        o = (gw.get("dhcp") or {}).get(str(vid)) or {}
        dhcp = None
        if o.get("enabled", True):
            try:
                rng = _ranges(net, addr, o)
            except GatewayError as e:
                blockers.append(f"síť {n['name']}: {e}")
                rng = None
            if rng:
                dns = [d for d in (n.get("dns") or []) if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(d))] or [str(addr)]
                dhcp = {"ranges": rng, "lease": o.get("lease") or LEASE_DEFAULT.get(zone, "12h"), "dns": dns}
            else:
                warnings.append(f"síť {n['name']}: podsíť {net} je na DHCP moc malá – bez DHCP serveru")
        nets.append({"vid": vid, "name": n["name"], "iface": iface, "address": f"{addr}/{net.prefixlen}",
                     "network": str(net), "gateway": str(addr), "zone": zone, "dhcp": dhcp})
        zones.setdefault(zone, []).append(iface)
    # VPN servers (vpn.py): each server is its own zone VPN-… with the interface wg-…
    vpn = [dict(v) for v in gw.get("vpn") or []]
    for v in vpn:
        zones[v["zone"]] = [v["iface"]]
    # links between sites (s2s.py): zone S2S-… with the link tunnels; None = the model without them – the reconcile leaves them alone
    s2s = [dict(e) for e in gw["s2s"]] if isinstance(gw.get("s2s"), list) else None
    for e in s2s or []:
        zones[e["zone"]] = [p["iface"] for p in e["paths"]]
    if not nets:
        blockers.append("brána: žádná síť lokality nemá podsíť – doplň ji v sítích (Nastavení → Sítě)")
    if not any(n["vid"] == mg_vid for n in nets):
        blockers.append("brána: síť managementu musí mít podsíť (brána v ní dostane adresu)")
    defaults = default_policies(zones)
    cells: dict[tuple[str, str], dict] = {k: {"action": v, "exceptions": []} for k, v in defaults.items()}
    for key, o in sorted((gw.get("policy") or {}).items()):
        src, _sep, dst = key.partition(">")
        if (src, dst) not in cells:
            warnings.append(f"úprava firewallu {src} → {dst} se nepoužije – zóna na bráně není")
            continue
        cells[(src, dst)] = {"action": o["action"], "exceptions": list(o.get("exceptions") or []), "custom": True}
    # into the configuration only pairs that allow something or have exceptions; denied ones without exceptions keep the default deny
    policies = [{"src": s, "dst": d, "action": c["action"], "exceptions": c["exceptions"]}
                for (s, d), c in cells.items() if c["action"] == "accept" or c["exceptions"]]
    admin_zone = next((z for z in TRUSTED if z in zones), None)
    admin = [n["network"] for n in nets if n["zone"] == admin_zone]
    if not admin:
        warnings.append("žádná síť s účelem management ani LAN – správa brány (Winbox, SSH) půjde jen z controlleru")
    admin += [a for a in extra_admin or [] if a not in admin]
    admin += [v["pool"] for v in vpn if v.get("admin") and v["pool"] not in admin]
    if w.get("mode") == "static":
        try:
            wn = ipaddress.IPv4Interface(w["address"]).network
            if any(wn.overlaps(s) for s in seen):
                blockers.append(f"WAN adresa {w['address']} leží v některé síti lokality")
        except (KeyError, ValueError):
            blockers.append("WAN: chybí statická adresa")
    # IPv6 (ipv6gw.py); None = the gateway settings do not know IPv6 – the reconcile leaves it alone
    from . import ipv6gw

    ipv6 = ipv6gw.model(gw, w, nets, zones, policies)
    if ipv6 and ipv6.get("capacity") is not None and len(ipv6["nets"]) > ipv6["capacity"]:
        blockers.append(f"IPv6: přidělený prefix má jen {ipv6['capacity']} sítí /64, sítí s IPv6 je {len(ipv6['nets'])}")
    # static DNS records (dnsrec.py); None = the model without them – the reconcile then leaves them alone
    dns_records = [dict(r) for r in gw["dns_records"]] if isinstance(gw.get("dns_records"), list) else None
    # IPsec tunnels (ipsec.py); None = the model without them – the reconcile leaves them alone
    ipsec = [dict(t) for t in gw["ipsec"]] if isinstance(gw.get("ipsec"), list) else None
    return ({"wan": w, "nets": nets, "zones": zones, "policies": policies, "admin": admin, "vpn": vpn,
             "admin_zone": admin_zone, "dns_records": dns_records, "s2s": s2s, "ipsec": ipsec, "ipv6": ipv6,
             "cells": {policy_key(s, d): {"action": c["action"], "exceptions": c["exceptions"],
                                          "default": defaults[(s, d)], "custom": bool(c.get("custom"))}
                       for (s, d), c in cells.items()}}, blockers, warnings)


# --- clean configuration (bootstrap at takeover) -----------------------------------------------------

def _net_lines(n: dict) -> list[str]:
    """L3 of one network: interface, address, DHCP. (Zone membership is handled by the firewall / reconcile.)"""
    L: list[str] = []
    vid = int(n["vid"])
    if n["iface"] != BRIDGE:
        L.append(f'/interface vlan add name={q(n["iface"])} interface={BRIDGE} vlan-id={vid} comment="mtc"')
    L.append(f'/ip address add address={q(n["address"])} interface={q(n["iface"])} comment={q("mtc v" + str(vid))}')
    if n.get("dhcp"):
        L += _dhcp_lines(n)
    return L


def _dhcp_lines(n: dict) -> list[str]:
    name, d = f"mtc-v{int(n['vid'])}", n["dhcp"]
    return [
        f'/ip pool add name={name} ranges={q(d["ranges"])} comment="mtc"',
        f'/ip dhcp-server add name={name} interface={q(n["iface"])} address-pool={name} lease-time={d["lease"]} '
        f'comment="mtc" disabled=no',
        f'/ip dhcp-server network add address={q(n["network"])} gateway={q(n["gateway"])} '
        f'dns-server={q(",".join(d["dns"]))} comment="mtc"',
    ]


def wan_lines(w: dict, secrets: dict | None = None, peer_dns: bool = True) -> list[str]:
    port, L = w["port"], []
    base = port
    if w.get("vlan"):
        L.append(f'/interface vlan add name={WAN_VLAN_IF} interface={q(port)} vlan-id={int(w["vlan"])} comment="mtc WAN"')
        base = WAN_VLAN_IF
    pd = "yes" if peer_dns else "no"
    if w["mode"] == "dhcp":
        L.append(f'/ip dhcp-client add interface={q(base)} use-peer-dns={pd} use-peer-ntp=no add-default-route=yes '
                 f'comment="mtc WAN" disabled=no')
    elif w["mode"] == "static":
        L.append(f'/ip address add address={q(w["address"])} interface={q(base)} comment="mtc WAN"')
        L.append(f'/ip route add dst-address=0.0.0.0/0 gateway={q(w["gateway"])} comment="mtc WAN"')
        if peer_dns:
            L.append(f'/ip dns set servers={q(",".join(w["dns"]))}')
    else:
        pw = (secrets or {}).get("wan_password")
        L.append(f'/interface pppoe-client add name={PPPOE_IF} interface={q(base)} user={q(w["user"])} '
                 f'password={q(pw) if pw is not None else q(SECRET_MASK)} add-default-route=yes use-peer-dns={pd} '
                 f'comment="mtc WAN" disabled=no')
    return L


def config_lines(model: dict, secrets: dict | None = None) -> list[str]:
    """The part of the bootstrap after the bridge and the VLAN table: WAN, networks, DNS, firewall."""
    g = model["gw"]
    dns = model.get("dns_servers")
    L = ["# --- brana: WAN ---"] + wan_lines(g["wan"], secrets, peer_dns=not dns)
    if dns:
        L.append(f'/ip dns set servers={q(",".join(dns))}')
    L.append("# --- brana: site lokality (adresa, DHCP) ---")
    for n in g["nets"]:
        L += _net_lines(n)
    L.append("/ip dns set allow-remote-requests=yes")
    from . import ipv6gw

    L += ipv6gw.config_lines(g.get("ipv6"))
    if g.get("vpn"):
        L.append("# --- brana: VPN servery (WireGuard) ---")
        for v in g["vpn"]:
            L += [ln for ln, _r in _vpn_server_pairs(v)]
    L.append(fwmatrix.render(g["zones"], g["policies"], g["admin"]).rstrip())
    if g.get("vpn"):
        L.append("# --- brana: VPN servery - pravidla a hlidani klientu ---")
        for v in g["vpn"]:
            for grp in _vpn_fw_pairs(v).values():
                L += [ln for ln, _r in grp]
        L += [ln for ln, _r in _vpn_watch_pairs({}, g["vpn"])[0]]
    # MAC Winbox only from the management network, do not announce neighbours (LLDP/MNDP) to the internet
    L.append(f'/tool mac-server mac-winbox set allowed-interface-list={q(g["admin_zone"]) if g.get("admin_zone") else "none"}')
    L.append(f":do {{ /ip neighbor discovery-settings set discover-interface-list=!{WAN_ZONE} }} on-error={{}}")
    return L


# --- reconciling the managed gateway with the intent ----------------------------------------------------------------

def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _fw_place(chain: str) -> str:
    return f'place-before=[find comment="{FW_PREFIX}{"input" if chain == "input" else "forward"} vychozi zakaz"]'


def _zone_rules(zone: str) -> list[str]:
    """Rules of a new internal zone (router services, traffic inside the zone) – before the default deny.
    A VPN zone has no traffic inside the zone: VPN clients do not see each other."""
    f = "/ip firewall filter add"
    L = [f'{f} chain=input action=accept in-interface-list={q(zone)} protocol={proto} dst-port={ports} '
         f'comment="{FW_PREFIX}input sluzby {zone}" {_fw_place("input")}' for proto, ports in fwmatrix.SERVICES]
    if zone.startswith(fwmatrix.VPN_ZONE_PREFIX):
        return []           # gateway services for the VPN zone are controlled by the server (vpn: DNS, ping) – _vpn_reconcile
    L.append(f'{f} chain=forward action=accept in-interface-list={q(zone)} out-interface-list={q(zone)} '
             f'comment="{FW_PREFIX}{zone} -> {zone}" {_fw_place("forward")}')
    return L


VPN_COMMENT = "mtc-vpn"


def _vpn_server_pairs(v: dict) -> list[tuple[str, str]]:
    """A new VPN server on the gateway: interface (the key is created on the gateway), address, input rule, MSS. (step, revert)"""
    i, port = v["iface"], int(v["port"])
    return [
        (f'/interface wireguard add name={q(i)} listen-port={port} mtu={int(v["mtu"])} comment="{VPN_COMMENT}"',
         f"/interface wireguard remove [find name={q(i)}]"),
        (f'/ip address add address={q(v["address"])} interface={q(i)} comment="{VPN_COMMENT}"',
         f"/ip address remove [find interface={q(i)}]"),
    ]


def _vpn_fw_pairs(v: dict) -> dict[str, list[tuple[str, str]]]:
    """Rules of one VPN server by group (key = comment): input to the port, MSS, FastTrack exception (the client rate limit
    goes through a queue that FastTrack bypasses), gateway DNS/NTP, denying ping of the gateway."""
    i, port, z = v["iface"], int(v["port"]), v["zone"]
    f, m = "/ip firewall filter", "/ip firewall mangle"
    c_in, c_mss, c_ft = f"{FW_PREFIX}wireguard {i}", f"{FW_PREFIX}mss {i}", f"{FW_PREFIX}bez fasttrack {i}"
    c_dns, c_ping = f"{FW_PREFIX}input sluzby {z}", f"{FW_PREFIX}bez ping {z}"
    ft_place = f'place-before=[find comment="{FW_PREFIX}fasttrack"]'
    out = {
        c_in: [(f'{f} add chain=input action=accept protocol=udp dst-port={port} comment={q(c_in)} {_fw_place("input")}',
                f"{f} remove [find comment={q(c_in)}]")],
        c_mss: [(f'{m} add chain=forward action=change-mss new-mss=clamp-to-pmtu protocol=tcp tcp-flags=syn in-interface={q(i)} '
                 f'passthrough=yes comment={q(c_mss)}', ""),
                (f'{m} add chain=forward action=change-mss new-mss=clamp-to-pmtu protocol=tcp tcp-flags=syn out-interface={q(i)} '
                 f'passthrough=yes comment={q(c_mss)}', f"{m} remove [find comment={q(c_mss)}]")],
        c_ft: [(f'{f} add chain=forward action=accept connection-state=established,related in-interface={q(i)} comment={q(c_ft)} {ft_place}', ""),
               (f'{f} add chain=forward action=accept connection-state=established,related out-interface={q(i)} comment={q(c_ft)} {ft_place}',
                f"{f} remove [find comment={q(c_ft)}]")],
    }
    if v.get("svc_dns", True):
        out[c_dns] = [(f'{f} add chain=input action=accept in-interface-list={q(z)} protocol=udp dst-port=53,123 comment={q(c_dns)} '
                       f'{_fw_place("input")}', ""),
                      (f'{f} add chain=input action=accept in-interface-list={q(z)} protocol=tcp dst-port=53 comment={q(c_dns)} '
                       f'{_fw_place("input")}', f"{f} remove [find comment={q(c_dns)}]")]
    if not v.get("svc_ping", True):
        out[c_ping] = [(f'{f} add chain=input action=drop in-interface-list={q(z)} protocol=icmp comment={q(c_ping)} '
                        f'place-before=[find comment="{FW_PREFIX}input ICMP"]', f"{f} remove [find comment={q(c_ping)}]")]
    return out


VPN_WATCH = "mtc-vpn-watch"


def vpn_watch_script(auto_ifaces: list[str]) -> str:
    """Gateway script (every 30 s): a client address change into the log; a key that moves between addresses at least 6×
    within 10 minutes (the original and a copy of the configuration fight over the connection) reports "dve mista" and
    for servers with the reaction "disable" turns the key off – even without the controller."""
    auto = "{" + ";".join(f"{q(i)}=true" for i in sorted(auto_ifaces)) + "}" if auto_ifaces else '[:toarray ""]'
    return f"""# mtc-vpn-watch: klienti VPN - zmena adresy, dve mista najednou (generuje controller)
:global mtcVpnEp
:global mtcVpnN
:global mtcVpnT
:if ([:typeof $mtcVpnEp] != "array") do={{ :set mtcVpnEp [:toarray ""]; :set mtcVpnN [:toarray ""]; :set mtcVpnT [:toarray ""] }}
:local auto {auto}
:foreach p in=[/interface wireguard peers find where comment~"^mtc-vpn " and disabled=no] do={{
  :local c [/interface wireguard peers get $p comment]
  :local id [:pick $c 8 [:len $c]]
  :local k ("p" . $id)
  :local ep [:tostr [/interface wireguard peers get $p current-endpoint-address]]
  :if ([:len $ep] > 0) do={{
    :local old ($mtcVpnEp->$k)
    :if ([:typeof $old] = "str" && $old != $ep) do={{
      :log info ("mtc-vpn: zmena " . $id . " " . $old . " " . $ep)
      :local t ($mtcVpnT->$k)
      :if ([:typeof $t] != "time" || ([:timestamp] - $t) > 10m) do={{ :set ($mtcVpnT->$k) [:timestamp]; :set ($mtcVpnN->$k) 0 }}
      :set ($mtcVpnN->$k) (($mtcVpnN->$k) + 1)
      :if (($mtcVpnN->$k) >= 6) do={{
        :log error ("mtc-vpn: dve mista " . $id . " " . $old . " " . $ep)
        :set ($mtcVpnN->$k) 0
        :local i [/interface wireguard peers get $p interface]
        :if ([:typeof ($auto->$i)] = "bool") do={{
          /interface wireguard peers disable $p
          :log error ("mtc-vpn: klic vypnut " . $id)
        }}
      }}
    }}
    :set ($mtcVpnEp->$k) $ep
  }}
}}
"""


def _vpn_watch_pairs(inv: dict, vpn: list[dict]) -> tuple[list[tuple[str, str]], bool]:
    import hashlib

    from .routeros import SCRIPT_POLICY, q_source

    scripts = {str(r.get("name")): r for r in _rows(inv, "scripts")}
    cur = scripts.get(VPN_WATCH)
    if not vpn:
        if cur is None:
            return [], False
        return [(f'/system scheduler remove [find name="{VPN_WATCH}"]', ""),
                (f'/system script remove [find name="{VPN_WATCH}"]', "")], True
    src = vpn_watch_script([v["iface"] for v in vpn if v.get("on_misuse") == "disable"])
    tag = f"mtc-vpn v{hashlib.sha256(src.encode()).hexdigest()[:8]}"
    if cur is not None and str(cur.get("comment") or "") == tag:
        return [], False
    if cur is None:
        return [(f'/system script add name="{VPN_WATCH}" policy={SCRIPT_POLICY} comment="{tag}" source={q_source(src)}',
                 f'/system script remove [find name="{VPN_WATCH}"]'),
                (f':if ([:len [/system scheduler find name="{VPN_WATCH}"]] = 0) do={{ /system scheduler add name="{VPN_WATCH}" '
                 f'interval=30s policy={SCRIPT_POLICY} comment="mtc-vpn" on-event="/system script run {VPN_WATCH}" }}',
                 f'/system scheduler remove [find name="{VPN_WATCH}"]')], True
    return [(f'/system script set [find name="{VPN_WATCH}"] comment="{tag}" source={q_source(src)}', "")], True


def cloud_of(inv: dict) -> dict | None:
    """IP Cloud state from the inventory (one record); None = the gateway has not reported it yet."""
    c = inv.get("cloud")
    if isinstance(c, list):
        c = c[0] if c else None
    return c if isinstance(c, dict) else None


def cloud_on(c: dict | None) -> bool:
    return bool(c) and str(c.get("ddns-enabled")).lower() in ("true", "yes")


def _vpn_reconcile(inv: dict, g: dict, members: set) -> tuple[list[tuple[str, str]], list[str]]:
    """VPN servers: interface, address, zone member, input rule, MSS; removed servers gone (with their clients)."""
    pairs: list[tuple[str, str]] = []
    changes: list[str] = []
    wg = {str(w.get("name")): w for w in _rows(inv, "wg")}
    addrs = {str(a.get("interface")): a for a in _rows(inv, "addresses") if str(a.get("dynamic")) not in ("true", "True")}
    fw = {str(r.get("comment")): r for r in _rows(inv, "fw_filter")}
    mangle = {str(r.get("comment")) for r in _rows(inv, "fw_mangle")}
    want = {v["iface"]: v for v in g.get("vpn") or []}
    if not isinstance(inv.get("fw_filter"), list):
        return pairs, changes
    for i, v in want.items():
        cur = wg.get(i)
        if cur is None:
            pairs += _vpn_server_pairs(v)
            changes.append(f"VPN server {v['name']}: rozhraní {i}, port {v['port']}, adresa {v['address']}")
        else:
            if str(cur.get("listen-port")) != str(v["port"]) or str(cur.get("mtu") or v["mtu"]) != str(v["mtu"]):
                pairs.append((f"/interface wireguard set [find name={q(i)}] listen-port={int(v['port'])} mtu={int(v['mtu'])}",
                              f"/interface wireguard set [find name={q(i)}] listen-port={cur.get('listen-port')} "
                              f"mtu={cur.get('mtu') or v['mtu']}"))
                changes.append(f"VPN server {v['name']}: port {cur.get('listen-port')} → {v['port']}")
            a = addrs.get(i)
            if a is None:
                pairs.append((f'/ip address add address={q(v["address"])} interface={q(i)} comment="{VPN_COMMENT}"',
                              f"/ip address remove [find interface={q(i)}]"))
            elif str(a.get("address")) != v["address"]:
                pairs.append((f"/ip address set [find interface={q(i)}] address={q(v['address'])}",
                              f"/ip address set [find interface={q(i)}] address={q(str(a.get('address')))}"))
                changes.append(f"VPN server {v['name']}: adresa {a.get('address')} → {v['address']}")
        if (v["zone"], i) not in members:
            pairs.append((f'/interface list member add list={q(v["zone"])} interface={q(i)} comment="mtc-fw"',
                          f"/interface list member remove [find list={q(v['zone'])} interface={q(i)}]"))
        groups = _vpn_fw_pairs(v)
        c_in = f"{FW_PREFIX}wireguard {i}"
        r_in = fw.get(c_in)
        for c, grp in groups.items():
            if c == c_in and r_in is not None:
                if str(r_in.get("dst-port")) != str(v["port"]):
                    pairs.append((f"/ip firewall filter set [find comment={q(c_in)}] dst-port={int(v['port'])}",
                                  f"/ip firewall filter set [find comment={q(c_in)}] dst-port={r_in.get('dst-port')}"))
                continue
            if c not in fw and c not in mangle:
                pairs += grp
        # disabled services: gateway DNS/NTP, ping
        for c in (f"{FW_PREFIX}input sluzby {v['zone']}", f"{FW_PREFIX}bez ping {v['zone']}"):
            if c in fw and c not in groups:
                pairs.append((f"/ip firewall filter remove [find comment={q(c)}]", ""))
                changes.append(f"VPN server {v['name']}: {'bez DNS brány' if 'sluzby' in c else 'ping brány povolen'}")
            elif c not in fw and c in groups:
                changes.append(f"VPN server {v['name']}: {'DNS brány' if 'sluzby' in c else 'bez pingu brány'}")
    for i, cur in sorted(wg.items()):
        if i in want or str(cur.get("comment") or "") != VPN_COMMENT:
            continue
        a = addrs.get(i)
        c_in, c_mss, c_ft = f"{FW_PREFIX}wireguard {i}", f"{FW_PREFIX}mss {i}", f"{FW_PREFIX}bez fasttrack {i}"
        zl = next((lst for lst, m in members if m == i), None)
        # a removed server: clients, address lists, rules, address, interface (nobody would know the new key anyway –
        # the revert restores the interface with a new key, clients would need a new configuration)
        pairs.append((f"/interface wireguard peers remove [find interface={q(i)}]", ""))
        pairs.append((f'/ip firewall address-list remove [find list~"^{i}(-|\\$)"]', ""))
        if c_in in fw:
            pairs.append((f"/ip firewall filter remove [find comment={q(c_in)}]",
                          f'/ip firewall filter add chain=input action=accept protocol=udp dst-port={fw[c_in].get("dst-port")} '
                          f'comment={q(c_in)} {_fw_place("input")}'))
        if c_mss in mangle:
            pairs.append((f"/ip firewall mangle remove [find comment={q(c_mss)}]", ""))
        for c in [c_ft] + ([f"{FW_PREFIX}input sluzby {zl}", f"{FW_PREFIX}bez ping {zl}"] if zl else []):
            if c in fw:
                pairs.append((f"/ip firewall filter remove [find comment={q(c)}]", ""))
        for lst, m in sorted(members):
            if m == i:
                pairs.append((f"/interface list member remove [find list={q(lst)} interface={q(i)}]",
                              f'/interface list member add list={q(lst)} interface={q(i)} comment="mtc-fw"'))
        if a is not None:
            pairs.append((f"/ip address remove [find interface={q(i)}]",
                          f'/ip address add address={q(str(a.get("address")))} interface={q(i)} comment="{VPN_COMMENT}"'))
        pairs.append((f"/interface wireguard remove [find name={q(i)}]",
                      f'/interface wireguard add name={q(i)} listen-port={cur.get("listen-port")} comment="{VPN_COMMENT}"'))
        changes.append(f"VPN server {i}: zrušit (i s klienty)")
    # DDNS via IP Cloud: enable when some server uses it as the connect address (only the admin disables it –
    # the cloud may have been running on the gateway before)
    cloud = cloud_of(inv)
    if (any(v.get("ddns") for v in want.values()) or any(e.get("ddns") for e in g.get("s2s") or [])) \
            and cloud is not None and not cloud_on(cloud):
        was = str(cloud.get("ddns-enabled") or "false")
        pairs.append(("/ip cloud set ddns-enabled=yes",
                      f"/ip cloud set ddns-enabled={'auto' if was == 'auto' else 'no'}"))
        changes.append("VPN: zapnout IP Cloud (DDNS jméno brány) – brána pak komunikuje se serverem MikroTiku (cloud.mikrotik.com)")
    wp, wch = _vpn_watch_pairs(inv, list(want.values()))
    pairs += wp
    if wch:
        changes.append("VPN: hlídání klientů na bráně (změna adresy, dvě místa najednou)")
    return pairs, changes


def _policy_line(p: dict) -> str:
    return (f'/ip firewall filter add chain=forward action={p["action"]} in-interface-list={q(p["src"])} '
            f'out-interface-list={q(p["dst"])} comment="{FW_PREFIX}{p["src"]} -> {p["dst"]}" {_fw_place("forward")}')


def reconcile(inv: dict, model: dict) -> tuple[list[str], list[str], list[str]]:
    """Difference of the gateway L3 part against the inventory: (steps, revert in step order, description of changes).

    Handles networks (interface, address, DHCP), zone membership, new/removed zones and policies between zones. WAN does
    not change after the takeover (a WAN change = a new takeover; comes with dual-WAN)."""
    g = model["gw"]
    pairs: list[tuple[str, str]] = []
    changes: list[str] = []
    addrs = [a for a in _rows(inv, "addresses") if str(a.get("dynamic")) not in ("true", "True")]
    vlan_if = {str(v.get("name")): v for v in _rows(inv, "vlans")}
    pools = {str(p.get("name")): p for p in _rows(inv, "ip_pools")}
    servers = {str(s.get("name")): s for s in _rows(inv, "dhcp_servers")}
    nets_cur = {str(x.get("address")): x for x in _rows(inv, "dhcp_networks")}
    lists = {str(x.get("name")) for x in _rows(inv, "if_lists")}
    members = {(str(m.get("list")), str(m.get("interface"))) for m in _rows(inv, "if_list_members")}
    fw = [r for r in _rows(inv, "fw_filter") if str(r.get("comment") or "").startswith(FW_PREFIX)]
    if not any(str(r.get("comment")) == f"{FW_PREFIX}forward vychozi zakaz" for r in fw):
        # the gateway firewall is not on the device (it was not taken over as a gateway) – do not reconcile anything blindly
        return [], [], []
    wan_ifs = set(g["zones"].get(WAN_ZONE) or [])
    want_ifaces = {n["iface"] for n in g["nets"]}
    new_zones = [z for z in g["zones"] if z not in lists]
    for z in new_zones:
        pairs.append((f'/interface list add name={q(z)} comment="mtc-fw zona"', f"/interface list remove [find name={q(z)}]"))
        for ln in _zone_rules(z):
            pairs.append((ln, ""))
        for c in (f"{FW_PREFIX}input sluzby {z}", f"{FW_PREFIX}{z} -> {z}"):
            pairs.append(("", f"/ip firewall filter remove [find comment={q(c)}]"))
        changes.append(f"nová zóna {z}")
    vp, vc = _vpn_reconcile(inv, g, members)
    pairs += vp
    changes += vc
    if g.get("ipv6") is not None:
        from . import ipv6gw

        ip6, c6 = ipv6gw.reconcile(inv, g["ipv6"])
        pairs += ip6
        changes += c6
    if g.get("s2s") is not None:
        from . import s2s

        sp, sc = s2s.reconcile(inv, g["s2s"], members)
        pairs += sp
        changes += sc
    if g.get("ipsec") is not None:
        from . import ipsec

        ip_p, ip_c = ipsec.reconcile(inv, g["ipsec"])
        pairs += ip_p
        changes += ip_c
    if g.get("dns_records") is not None:
        from . import dnsrec

        dp, dc = dnsrec.reconcile(inv, g["dns_records"])
        pairs += dp
        changes += dc
    # DHCP servers that should no longer be (removed network, DHCP turned off, `mtc-lan` from the default configuration) –
    # before the new ones: only one server may be on an interface
    want_srv = {f"mtc-v{int(n['vid'])}": n for n in g["nets"] if n.get("dhcp")}
    for name, srv in sorted(servers.items()):
        if not re.fullmatch(r"mtc-v\d+|mtc-lan", name) or name in want_srv:
            continue
        iface = str(srv.get("interface"))
        net_key = None
        for a in addrs:
            if str(a.get("interface")) == iface:
                try:
                    k = str(ipaddress.IPv4Interface(str(a.get("address"))).network)
                except ValueError:
                    continue
                net_key = k if k in nets_cur else net_key
        pairs += _drop_dhcp(name, srv, pools.get(name), net_key, nets_cur)
        nets_cur = {k: v for k, v in nets_cur.items() if k != net_key}
        changes.append(f"DHCP server {name} na {iface}: zrušit")
    for n in g["nets"]:
        vid, iface, name = int(n["vid"]), n["iface"], f"mtc-v{int(n['vid'])}"
        cur_a = next((a for a in addrs if str(a.get("interface")) == iface), None)
        fresh = cur_a is None
        if iface != BRIDGE and iface not in vlan_if:
            pairs.append((f'/interface vlan add name={q(iface)} interface={BRIDGE} vlan-id={vid} comment="mtc"',
                          f"/interface vlan remove [find name={q(iface)}]"))
        if fresh:
            pairs.append((f'/ip address add address={q(n["address"])} interface={q(iface)} comment={q("mtc v" + str(vid))}',
                          f"/ip address remove [find interface={q(iface)} address={q(n['address'])}]"))
            changes.append(f"síť {n['name']} (VLAN {vid}): adresa {n['address']}")
        elif str(cur_a.get("address")) != n["address"]:
            old = str(cur_a.get("address"))
            pairs.append((f"/ip address set [find interface={q(iface)} address={q(old)}] address={q(n['address'])}",
                          f"/ip address set [find interface={q(iface)} address={q(n['address'])}] address={q(old)}"))
            changes.append(f"síť {n['name']}: adresa {old} → {n['address']}")
        d, srv = n.get("dhcp"), servers.get(name)
        if d and not srv:
            for ln in _dhcp_lines(n):
                pairs.append((ln, ""))
            pairs.append(("", f"/ip pool remove [find name={name}]"))
            pairs.append(("", f"/ip dhcp-server remove [find name={name}]"))
            pairs.append(("", f"/ip dhcp-server network remove [find address={q(n['network'])}]"))
            changes.append(f"síť {n['name']}: DHCP {d['ranges']}")
        elif d and srv:
            cp = str((pools.get(name) or {}).get("ranges") or "")
            if cp != d["ranges"]:
                pairs.append((f"/ip pool set [find name={name}] ranges={q(d['ranges'])}",
                              f"/ip pool set [find name={name}] ranges={q(cp)}"))
                changes.append(f"síť {n['name']}: rozsah DHCP {cp} → {d['ranges']}")
            cl = str(srv.get("lease-time") or "")
            if cl and _secs(cl) != _secs(d["lease"]):
                pairs.append((f"/ip dhcp-server set [find name={name}] lease-time={d['lease']}",
                              f"/ip dhcp-server set [find name={name}] lease-time={cl}"))
                changes.append(f"síť {n['name']}: doba zápůjčky {cl} → {d['lease']}")
            cn = nets_cur.get(n["network"])
            want_dns = ",".join(d["dns"])
            if cn is None:
                old_net = next((k for k, x in nets_cur.items() if str(x.get("gateway")) == str((cur_a or {}).get("address", "")).split("/")[0]), None)
                if old_net:
                    pairs.append((f"/ip dhcp-server network set [find address={q(old_net)}] address={q(n['network'])} "
                                  f"gateway={q(n['gateway'])} dns-server={q(want_dns)}",
                                  f"/ip dhcp-server network set [find address={q(n['network'])}] address={q(old_net)} "
                                  f"gateway={q(str(nets_cur[old_net].get('gateway') or ''))} "
                                  f"dns-server={q(str(nets_cur[old_net].get('dns-server') or ''))}"))
                else:
                    pairs.append((f'/ip dhcp-server network add address={q(n["network"])} gateway={q(n["gateway"])} '
                                  f'dns-server={q(want_dns)} comment="mtc"',
                                  f"/ip dhcp-server network remove [find address={q(n['network'])}]"))
            elif str(cn.get("gateway") or "") != n["gateway"] or str(cn.get("dns-server") or "") != want_dns:
                pairs.append((f"/ip dhcp-server network set [find address={q(n['network'])}] gateway={q(n['gateway'])} "
                              f"dns-server={q(want_dns)}",
                              f"/ip dhcp-server network set [find address={q(n['network'])}] "
                              f"gateway={q(str(cn.get('gateway') or ''))} dns-server={q(str(cn.get('dns-server') or ''))}"))
                changes.append(f"síť {n['name']}: DNS/brána v DHCP")
        if (n["zone"], iface) not in members:
            for lst, i in sorted(members):
                if i == iface and lst != n["zone"] and lst in ZONE_OF.values():
                    pairs.append((f"/interface list member remove [find list={q(lst)} interface={q(iface)}]",
                                  f'/interface list member add list={q(lst)} interface={q(iface)} comment="mtc-fw"'))
            pairs.append((f'/interface list member add list={q(n["zone"])} interface={q(iface)} comment="mtc-fw"',
                          f"/interface list member remove [find list={q(n['zone'])} interface={q(iface)}]"))
            if not fresh:
                changes.append(f"síť {n['name']}: zóna {n['zone']}")
    # networks that disappeared from the intent (our vlan<id> interfaces above the bridge)
    for iface in sorted(vlan_if):
        if not re.fullmatch(r"vlan\d+", iface) or iface in want_ifaces or iface in wan_ifs:
            continue
        if str(vlan_if[iface].get("interface")) != BRIDGE:
            continue
        for lst, i in sorted(members):
            if i == iface:
                pairs.append((f"/interface list member remove [find list={q(lst)} interface={q(iface)}]",
                              f'/interface list member add list={q(lst)} interface={q(iface)} comment="mtc-fw"'))
        for a in addrs:
            if str(a.get("interface")) == iface:
                pairs.append((f"/ip address remove [find interface={q(iface)}]",
                              f'/ip address add address={q(str(a.get("address")))} interface={q(iface)} comment="mtc"'))
        pairs.append((f"/interface vlan remove [find name={q(iface)}]",
                      f'/interface vlan add name={q(iface)} interface={BRIDGE} '
                      f'vlan-id={q(str(vlan_if[iface].get("vlan-id")))} comment="mtc"'))
        changes.append(f"zrušit síť na {iface}")
    # policies between zones (different zones; rules inside a zone and services are kept by _zone_rules). A pair with exceptions
    # has its own chain mtc-SRC-DST; on a change the whole pair is replaced (the rule in forward + the chain) and the revert
    # restores the original rules from the inventory.
    fwd_cur: dict[tuple[str, str], dict] = {}
    for r in fw:
        m = re.fullmatch(re.escape(FW_PREFIX) + r"([A-Z][A-Z0-9_-]*) -> ([A-Z][A-Z0-9_-]*)", str(r.get("comment")))
        if m and m.group(1) != m.group(2) and str(r.get("chain")) == "forward":
            fwd_cur[(m.group(1), m.group(2))] = r
    chain_cur: dict[str, list[dict]] = {}
    for r in _rows(inv, "fw_filter"):
        ch = str(r.get("chain") or "")
        if ch.startswith(fwmatrix.CHAIN_PREFIX) and str(r.get("comment") or "").startswith(FW_PREFIX):
            chain_cur.setdefault(ch, []).append(r)
    want_pol = {(p["src"], p["dst"]): p for p in g["policies"]}

    def said(s_: str, d_: str, p: dict) -> str:
        n = len(p.get("exceptions") or [])
        if p["action"] == "accept":
            return f"firewall: {s_} → {d_} povolit, výjimek: {n}" if n else _T(f"firewall: {s_} → {d_} povolit")
        return f"firewall: {s_} → {d_} zakázat, výjimek: {n}" if n else f"firewall: {s_} → {d_} zakázat"

    for key in list(want_pol) + sorted(k for k in fwd_cur if k not in want_pol):
        s_, d_ = key
        want, cur = want_pol.get(key), fwd_cur.get(key)
        ch = fwmatrix.chain_name(s_, d_)
        cur_chain = chain_cur.get(str((cur or {}).get("jump-target") or ch), []) if cur else chain_cur.get(ch, [])
        if fwmatrix.pair_signature(want) == fwmatrix.rows_signature(cur, cur_chain):
            continue
        c = f"{FW_PREFIX}{s_} -> {d_}"
        simple = want is not None and not want.get("exceptions") and cur is not None \
            and str(cur.get("action")) in fwmatrix.ACTIONS and not cur_chain
        if simple:
            pairs.append((f"/ip firewall filter set [find comment={q(c)}] action={want['action']}",
                          f"/ip firewall filter set [find comment={q(c)}] action={cur.get('action')}"))
            changes.append(said(s_, d_, want))
            continue
        old_ch = str((cur or {}).get("jump-target") or ch)
        # remove the old ones (the chain only after the rule that jumps into it), the revert restores them in the original order
        if cur is not None:
            pairs.append((f"/ip firewall filter remove [find comment={q(c)}]", ""))
        if cur_chain:
            pairs.append((f"/ip firewall filter remove [find chain={q(old_ch)}]", ""))
        if want is not None:
            lines, fwd = fwmatrix.pair_lines(want, _fw_place("forward"))
            for ln in lines:
                pairs.append((ln, ""))
            pairs.append((fwd, ""))
        # the revert runs in the opposite order to how it is written here: the new rule and chain gone, then the old
        # chain rules in the original order and finally the jump into it
        if cur is not None:
            old = dict(cur)
            old.setdefault("in-interface-list", s_)
            old.setdefault("out-interface-list", d_)
            pairs.append(("", fwmatrix.row_line(old, _fw_place("forward"))))
        for r in reversed(cur_chain):
            pairs.append(("", fwmatrix.row_line(r)))
        if want is not None:
            if want.get("exceptions"):
                pairs.append(("", f"/ip firewall filter remove [find chain={q(ch)}]"))
            pairs.append(("", f"/ip firewall filter remove [find comment={q(c)}]"))
        changes.append(said(s_, d_, want) if want else f"firewall: zrušit pravidlo {s_} → {d_}")
    # who may manage the router (address-list mtc-admin); without the section in the inventory (older data) leave it
    if isinstance(inv.get("fw_admin"), list):
        cur_adm = {str(x.get("address")) for x in _rows(inv, "fw_admin") if str(x.get("dynamic")) not in ("true", "True")}
        for a in g["admin"]:
            if a not in cur_adm:
                pairs.append((f'/ip firewall address-list add list={fwmatrix.ADMIN_LIST} address={q(a)} '
                              f'comment="{FW_PREFIX}sprava routeru"',
                              f"/ip firewall address-list remove [find list={fwmatrix.ADMIN_LIST} address={q(a)}]"))
                changes.append(f"správa routeru povolena z {a}")
        for a in sorted(cur_adm - set(g["admin"])):
            pairs.append((f"/ip firewall address-list remove [find list={fwmatrix.ADMIN_LIST} address={q(a)}]",
                          f'/ip firewall address-list add list={fwmatrix.ADMIN_LIST} address={q(a)} '
                          f'comment="{FW_PREFIX}sprava routeru"'))
            changes.append(f"správa routeru už ne z {a}")
    apply = [a for a, _ in pairs if a]
    revert = [r for _, r in pairs if r]
    return apply, revert, changes


def _drop_dhcp(name: str, srv: dict, pool: dict | None, net_key: str | None, nets_cur: dict) -> list[tuple[str, str]]:
    out = [(f"/ip dhcp-server remove [find name={name}]",
            f'/ip dhcp-server add name={name} interface={q(str(srv.get("interface")))} address-pool={name} '
            f'lease-time={srv.get("lease-time") or "12h"} comment="mtc" disabled=no')]
    if pool:
        # the revert goes in the opposite order: the pool must come back before the server, hence it is listed after it
        out.append((f"/ip pool remove [find name={name}]",
                    f'/ip pool add name={name} ranges={q(str(pool.get("ranges") or ""))} comment="mtc"'))
    if net_key:
        x = nets_cur[net_key]
        out.append((f"/ip dhcp-server network remove [find address={q(net_key)}]",
                    f'/ip dhcp-server network add address={q(net_key)} gateway={q(str(x.get("gateway") or ""))} '
                    f'dns-server={q(str(x.get("dns-server") or ""))} comment="mtc"'))
    return out


def _secs(v: str) -> int:
    """RouterOS duration (`12h`, `1d`, `00:30:00`, `1d2h`) to seconds – for comparison."""
    v = str(v)
    if ":" in v:
        days = 0
        m = re.match(r"(?:(\d+)w)?(?:(\d+)d)?(.*)", v)
        if m:
            days = int(m.group(1) or 0) * 7 + int(m.group(2) or 0)
            v = m.group(3)
        h, mi, s = (v.split(":") + ["0", "0"])[:3]
        return days * 86400 + int(h or 0) * 3600 + int(mi or 0) * 60 + int(s or 0)
    total = 0
    for num, unit in re.findall(r"(\d+)([wdhms])", v):
        total += int(num) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    return total
