"""Zone firewall ("a small Fortinet") for RouterOS v7.

- zone = /interface list (WAN, LAN, later HOSTE, IOT…),
- object = /ip firewall address-list (e.g. mtc-admin = who may manage the router),
- policy = a pair of zones source → destination with an accept/drop action; a default deny at the end,
- exceptions of a pair = its own chain `mtc-SRC-DST` (jump from forward), in it the exceptions with the opposite
  action and at the end the cell's default action; a pair without exceptions is one rule in forward.

Before the matrix general rules following the MikroTik defconf (established connections, invalid packets, ICMP, WAN
without dstnat). Rules have the comment `mtc-fw: …` – the "Zone matrix" view in the UI (firewall.py) reads them the
same way as a manual configuration.
Note: the `mtc:` prefix belongs to tunnel rules (provisioning), hence `mtc-fw:`.
"""

from __future__ import annotations

import ipaddress
import re

from .routeros import q

ZONE_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,15}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
ACTIONS = ("accept", "drop")
ADMIN_LIST = "mtc-admin"
VPN_ZONE_PREFIX = "VPN-"
LIST_RE = re.compile(r"^list:([a-z0-9][a-z0-9-]{0,62})$")
# router services for internal zones: DNS, DHCP, NTP
SERVICES = (("udp", "53,67,123"), ("tcp", "53"))


# services for exceptions: key → [(protocol, ports)]; an empty list = any traffic
SERVICE_PRESETS: dict[str, list[tuple[str, str | None]]] = {
    "any": [],
    "web": [("tcp", "80,443")],
    "print": [("tcp", "9100,631,515")],
    "dns": [("udp", "53"), ("tcp", "53")],
    "ntp": [("udp", "123")],
    "ssh": [("tcp", "22")],
    "rdp": [("tcp", "3389"), ("udp", "3389")],
    "smb": [("tcp", "445")],
    "mail": [("tcp", "25,465,587,993,995")],
    "icmp": [("icmp", None)],
}
CUSTOM_RE = re.compile(r"^(tcp|udp):(\d{1,5}(-\d{1,5})?)(,\d{1,5}(-\d{1,5})?){0,9}$")
MAX_EXCEPTIONS = 32
CHAIN_PREFIX = "mtc-"


class MatrixError(ValueError):
    pass


def service_parts(key: str) -> list[tuple[str, str | None]]:
    """Exception service → [(protocol, ports)]. Custom: "tcp:8080", "udp:5000-5100", "tcp:80,443"."""
    if key in SERVICE_PRESETS:
        return SERVICE_PRESETS[key]
    if CUSTOM_RE.match(key):
        proto, ports = key.split(":", 1)
        for part in ports.split(","):
            lo, _sep, hi = part.partition("-")
            if not 1 <= int(lo) <= 65535 or hi and not int(lo) <= int(hi) <= 65535:
                raise MatrixError(f"neplatný port ve službě {key!r}")
        return [(proto, ports)]
    raise MatrixError(f"neznámá služba {key!r} (např. web, dns, tcp:8080)")


def _cidr(v: object, i: int, side: str) -> str | None:
    """IPv4 address / network, or an address list `list:name` (VPN client or server)."""
    if v in (None, ""):
        return None
    if LIST_RE.match(str(v).strip()):
        return str(v).strip()
    try:
        n = ipaddress.IPv4Network(str(v).strip(), strict=False)
    except ValueError:
        if side == "src":
            raise MatrixError(f"výjimka {i}: odkud – neplatná IPv4 adresa nebo síť {v!r}") from None
        raise MatrixError(f"výjimka {i}: kam – neplatná IPv4 adresa nebo síť {v!r}") from None
    return str(n.network_address) if n.prefixlen == 32 else str(n)


def clean_cell(data: dict) -> dict:
    """Settings of one matrix cell from the UI → stored form {action, exceptions[{src, dst, service, note}]}.
    An exception has the opposite action of the cell (deny with exceptions = allowed destinations, allow with
    exceptions = denied ones)."""
    action = str(data.get("action") or "")
    if action not in ACTIONS:
        raise MatrixError("akce accept nebo drop")
    raw = data.get("exceptions") or []
    if not isinstance(raw, list) or len(raw) > MAX_EXCEPTIONS:
        raise MatrixError(f"nejvýš {MAX_EXCEPTIONS} výjimek")
    out, seen = [], set()
    for i, e in enumerate(raw, 1):
        if not isinstance(e, dict):
            raise MatrixError(f"výjimka {i}: neplatný záznam")
        src, dst = _cidr(e.get("src"), i, "src"), _cidr(e.get("dst"), i, "dst")
        svc = str(e.get("service") or "any").strip().lower()
        service_parts(svc)
        if not src and not dst and svc == "any":
            raise MatrixError(f"výjimka {i} nemá žádnou podmínku – změň raději výchozí akci buňky")
        key = (src, dst, svc)
        if key in seen:
            raise MatrixError(f"výjimka {i} je tam dvakrát")
        seen.add(key)
        note = re.sub(r"\s+", " ", str(e.get("note") or "")).strip()[:80]
        out.append({"src": src, "dst": dst, "service": svc, "note": note or None})
    return {"action": action, "exceptions": out}


def chain_name(src: str, dst: str) -> str:
    return f"{CHAIN_PREFIX}{src}-{dst}"


def pair_lines(p: dict, place: str = "") -> tuple[list[str], str]:
    """Rules of one zone pair: (lines of its own chain, rule in forward). Without exceptions it is one rule in forward;
    with exceptions a jump into the chain mtc-SRC-DST, in it the exceptions in order and finally the cell's default
    action. Every chain ends with its own decision – nothing falls back from it into forward."""
    f = "/ip firewall filter add"
    src, dst, act = p["src"], p["dst"], p["action"]
    c = f"mtc-fw: {src} -> {dst}"
    exc = p.get("exceptions") or []
    tail = f" {place}" if place else ""
    if not exc:
        return [], (f'{f} chain=forward action={act} in-interface-list={q(src)} out-interface-list={q(dst)} '
                    f'comment="{c}"{tail}')
    ch = chain_name(src, dst)
    other = "drop" if act == "accept" else "accept"
    L = []
    n = 0
    for e in exc:
        for proto, ports in service_parts(e["service"]) or [(None, None)]:
            n += 1
            cond = "".join([_addr_cond("src", e.get("src")), _addr_cond("dst", e.get("dst")),
                            f" protocol={proto}" if proto else "", f" dst-port={ports}" if ports else ""])
            L.append(f'{f} chain={ch} action={other}{cond} comment="{c} vyjimka {n}"')
    L.append(f'{f} chain={ch} action={act} comment="{c} vychozi"')
    return L, (f'{f} chain=forward action=jump jump-target={ch} in-interface-list={q(src)} out-interface-list={q(dst)} '
               f'comment="{c}"{tail}')


def _addr_cond(side: str, v: str | None) -> str:
    if not v:
        return ""
    m = LIST_RE.match(v)
    return f" {side}-address-list={q(m.group(1))}" if m else f" {side}-address={q(v)}"


def _row_addr(r: dict, side: str) -> str | None:
    lst = r.get(f"{side}-address-list")
    return f"list:{lst}" if lst else _norm_addr(r.get(f"{side}-address"))


def pair_signature(p: dict | None) -> tuple:
    """Comparable form of a pair (from the model) – the same as `rows_signature` from the inventory."""
    if p is None:
        return ()
    exc = p.get("exceptions") or []
    if not exc:
        return ((p["action"], None),)
    other = "drop" if p["action"] == "accept" else "accept"
    rows = [("jump", chain_name(p["src"], p["dst"]))]
    for e in exc:
        for proto, ports in service_parts(e["service"]) or [(None, None)]:
            rows.append((other, e.get("src") or None, e.get("dst") or None, proto, ports))
    rows.append((p["action"], None, None, None, None))
    return tuple(rows)


def rows_signature(fwd: dict | None, chain: list[dict]) -> tuple:
    """Comparable form of a pair from the inventory: the rule in forward + the rules of its chain in order."""
    if fwd is None:
        return ()
    act = str(fwd.get("action") or "accept")
    if act != "jump":
        return ((act, None),)
    rows: list[tuple] = [("jump", str(fwd.get("jump-target") or ""))]
    for r in chain:
        rows.append((str(r.get("action") or "accept"), _row_addr(r, "src"), _row_addr(r, "dst"),
                     r.get("protocol") or None, r.get("dst-port") or None))
    return tuple(rows)


def _norm_addr(v: object) -> str | None:
    if not v:
        return None
    s = str(v)
    return s[:-3] if s.endswith("/32") else s


def row_line(r: dict, place: str = "") -> str:
    """A rule from the inventory back as a command (for revert). Only fields the controller writes itself."""
    parts = ["/ip firewall filter add"]
    for k in ("chain", "action", "jump-target", "in-interface-list", "out-interface-list", "src-address", "dst-address",
              "src-address-list", "dst-address-list", "protocol", "dst-port"):
        if r.get(k):
            parts.append(f"{k}={q(str(r[k])) if k not in ('chain', 'action', 'protocol') else r[k]}")
    if r.get("comment"):
        parts.append(f"comment={q(str(r['comment']))}")
    if place:
        parts.append(place)
    return " ".join(parts)


def validate(zones: dict[str, list[str]], policies: list[dict], admin: list[str], wan: str = "WAN") -> None:
    if wan not in zones:
        raise MatrixError(f"chybí zóna {wan}")
    for z, members in zones.items():
        if not ZONE_RE.match(z):
            raise MatrixError(f"neplatné jméno zóny {z!r} (velká písmena, číslice, max 16)")
        for m in members:
            if not IFACE_RE.match(m):
                raise MatrixError(f"neplatné rozhraní {m!r} v zóně {z}")
    seen = set()
    for p in policies:
        if p.get("src") not in zones or p.get("dst") not in zones:
            raise MatrixError(f"politika {p.get('src')} → {p.get('dst')}: neznámá zóna")
        if p.get("action") not in ACTIONS:
            raise MatrixError(f"politika {p['src']} → {p['dst']}: akce accept nebo drop")
        for e in p.get("exceptions") or []:
            service_parts(str(e.get("service") or "any"))
        if (p["src"], p["dst"]) in seen:
            raise MatrixError(f"politika {p['src']} → {p['dst']} je dvakrát")
        seen.add((p["src"], p["dst"]))
    for a in admin:
        try:
            ipaddress.ip_network(a, strict=False)
        except ValueError:
            raise MatrixError(f"neplatná adresa správy {a!r}") from None


V6_PREFIX = "mtc-fw: v6"


def v6_lines(zones: dict[str, list[str]], policies: list[dict], wan: str = "WAN", intra_allow: bool = True) -> list[str]:
    """IPv6 firewall of the gateway: the router only ICMPv6, DHCPv6 client and services (DNS, NTP) from internal zones,
    otherwise deny; forward by the zone matrix (cell actions – exceptions with IPv4 addresses apply to IPv4 only),
    nothing from WAN. The `mtc-fw: v6 …` comments are unique – the reconcile (ipv6gw.py) compares their order."""
    g = "/ipv6 firewall filter add"
    inner = [z for z in zones if z != wan]
    L = [f'{g} chain=input action=accept connection-state=established,related,untracked comment="{V6_PREFIX} input navazana"',
         f'{g} chain=input action=drop connection-state=invalid comment="{V6_PREFIX} input neplatne"',
         f'{g} chain=input action=accept protocol=icmpv6 comment="{V6_PREFIX} input ICMP"',
         f'{g} chain=input action=accept protocol=udp dst-port=546 src-address=fe80::/10 comment="{V6_PREFIX} DHCP klient"']
    for z in inner:
        if z.startswith(VPN_ZONE_PREFIX):
            continue
        for k, (proto, ports) in enumerate(SERVICES):
            L.append(f'{g} chain=input action=accept in-interface-list={q(z)} protocol={proto} dst-port={ports} '
                     f'comment="{V6_PREFIX} input sluzby {z} {k + 1}"')
    L += [f'{g} chain=input action=drop comment="{V6_PREFIX} input vychozi zakaz"',
          f'{g} chain=forward action=accept connection-state=established,related,untracked comment="{V6_PREFIX} navazana"',
          f'{g} chain=forward action=drop connection-state=invalid comment="{V6_PREFIX} neplatne"',
          f'{g} chain=forward action=accept protocol=icmpv6 comment="{V6_PREFIX} ICMP"',
          f'{g} chain=forward action=drop in-interface-list={wan} comment="{V6_PREFIX} z {wan}"']
    for p in policies:
        if p["action"] == "accept" and p["src"] != wan:
            L.append(f'{g} chain=forward action=accept in-interface-list={q(p["src"])} out-interface-list={q(p["dst"])} '
                     f'comment="{V6_PREFIX} {p["src"]} -> {p["dst"]}"')
    if intra_allow:
        for z in inner:
            if not z.startswith(VPN_ZONE_PREFIX):
                L.append(f'{g} chain=forward action=accept in-interface-list={q(z)} out-interface-list={q(z)} '
                         f'comment="{V6_PREFIX} {z} -> {z}"')
    L.append(f'{g} chain=forward action=drop comment="{V6_PREFIX} forward vychozi zakaz"')
    return L


def render(zones: dict[str, list[str]], policies: list[dict], admin: list[str], wan: str = "WAN",
           intra_allow: bool = True) -> str:
    """The whole firewall for a clean configuration (default configuration of the firewall role).

    zones: {"WAN": ["ether1"], "LAN": ["bridge"]}; policies: [{"src", "dst", "action"}];
    admin: networks management is allowed from (Winbox, SSH, WebFig); intra_allow: traffic inside a zone allowed."""
    validate(zones, policies, admin, wan)
    inner = [z for z in zones if z != wan]
    L: list[str] = ["# --- zony (interface listy) ---"]
    for z, members in zones.items():
        L.append(f"/interface list add name={q(z)} comment=\"mtc-fw zona\"")
        for m in members:
            L.append(f"/interface list member add list={q(z)} interface={q(m)} comment=\"mtc-fw\"")
    L.append("# --- objekty (address listy) ---")
    for a in admin:
        L.append(f"/ip firewall address-list add list={ADMIN_LIST} address={q(a)} comment=\"mtc-fw: sprava routeru\"")
    f = "/ip firewall filter add"
    L += ["# --- input: router sam ---",
          f'{f} chain=input action=accept connection-state=established,related,untracked comment="mtc-fw: input navazana"',
          f'{f} chain=input action=drop connection-state=invalid comment="mtc-fw: input neplatne"',
          f'{f} chain=input action=accept protocol=icmp comment="mtc-fw: input ICMP"',
          f'{f} chain=input action=accept dst-address=127.0.0.1 comment="mtc-fw: input loopback (CAPsMAN)"',
          f'{f} chain=input action=accept src-address-list={ADMIN_LIST} in-interface-list=!{wan} '
          f'comment="mtc-fw: input sprava z {ADMIN_LIST}"']
    for z in inner:
        if z.startswith(VPN_ZONE_PREFIX):
            continue        # gateway services for VPN are controlled by the server (gwcfg._vpn_fw_pairs)
        for proto, ports in SERVICES:
            L.append(f'{f} chain=input action=accept in-interface-list={q(z)} protocol={proto} dst-port={ports} '
                     f'comment="mtc-fw: input sluzby {z}"')
    L.append(f'{f} chain=input action=drop comment="mtc-fw: input vychozi zakaz"')
    L += ["# --- forward: matice zon ---",
          f'{f} chain=forward action=fasttrack-connection hw-offload=yes connection-state=established,related '
          f'comment="mtc-fw: fasttrack"',
          f'{f} chain=forward action=accept connection-state=established,related,untracked comment="mtc-fw: navazana"',
          f'{f} chain=forward action=drop connection-state=invalid comment="mtc-fw: neplatne"',
          f'{f} chain=forward action=drop in-interface-list={wan} connection-nat-state=!dstnat connection-state=new '
          f'comment="mtc-fw: {wan} bez dstnat"']
    chains: list[str] = []
    for p in policies:
        ch, fwd = pair_lines(p)
        chains += ch
        L.append(fwd)
    if intra_allow:
        for z in inner:
            if z.startswith(VPN_ZONE_PREFIX):
                continue        # VPN clients do not see each other
            L.append(f'{f} chain=forward action=accept in-interface-list={q(z)} out-interface-list={q(z)} '
                     f'comment="mtc-fw: {z} -> {z}"')
    L.append(f'{f} chain=forward action=drop comment="mtc-fw: forward vychozi zakaz"')
    if chains:
        L.append("# --- vyjimky mezi zonami (retezec na dvojici zon) ---")
        L += chains
    L += ["# --- NAT ---",
          f'/ip firewall nat add chain=srcnat action=masquerade out-interface-list={wan} ipsec-policy=out,none '
          f'comment="mtc-fw: maskarada {wan}"',
          "# --- IPv6: stejna matice zon, z WAN nic ---"]
    L += v6_lines(zones, policies, wan, intra_allow)
    return "\n".join(L) + "\n"


def matrix(zones: dict[str, list[str]], policies: list[dict], wan: str = "WAN", intra_allow: bool = True) -> dict:
    """Matrix for display: {source: {destination: accept|drop}} including the default deny (exceptions are not shown here)."""
    pol = {(p["src"], p["dst"]): p["action"] for p in policies}
    out: dict[str, dict[str, str]] = {}
    for s in zones:
        out[s] = {}
        for d in zones:
            if (s, d) in pol:
                out[s][d] = pol[(s, d)]
            elif s == d and s != wan and intra_allow and not s.startswith(VPN_ZONE_PREFIX):
                out[s][d] = "accept"
            else:
                out[s][d] = "drop"
    return out
