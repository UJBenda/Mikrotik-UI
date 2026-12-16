"""IPv6 na WAN řízené brány: prefix od poskytovatele, adresy sítí (SLAAC), firewall IPv6 podle zón.

Nastavení je v nastavení brány pod klíčem `ipv6` (bez klíče = brána, na které IPv6 controller nespravuje – sladění
ji nechá být) a u sítí `dhcp[vid].ipv6` (výchozí zapnuto).

- **pd** – DHCPv6 klient na lince (u PPPoE na jeho rozhraní) žádá prefix (volitelně i adresu linky), ten se uloží do
  poolu `mtc-v6` po /64. Na ethernetové lince se zapne příjem RA (výchozí trasa od poskytovatele), u PPPoE ji
  přidá klient.
- **static** – pevná adresa linky, brána poskytovatele (výchozí trasa ::/0) a přidělený prefix (/48–/64), ze
  kterého controller vytvoří pool `mtc-v6` po /64.
- **off** – nic z výše uvedeného (co controller dřív vytvořil, odstraní); firewall IPv6 zůstává.
- Každá zapnutá síť dostane `::1/64` z poolu s `advertise=yes` (SLAAC); RA ohlašuje DNS brány (`advertise-dns`).
- Firewall IPv6 (`fwmatrix.v6_lines`) kopíruje matici zón; výjimky s adresami IPv4 platí jen pro IPv4.
  Router přijímá jen ICMPv6, DHCPv6 klienta a služby (DNS, NTP) z vnitřních zón; správa jen přes IPv4.
  Při rozdílu se celá sada `mtc-fw: v6 …` vymění najednou (návrat vrátí původní pravidla).
"""
from __future__ import annotations

import ipaddress
from typing import Any

from . import fwmatrix
from .routeros import q

POOL = "mtc-v6"
WAN_COMMENT = "mtc WAN v6"
MODES = ("off", "pd", "static")


class Ipv6Error(ValueError):
    pass


def validate(v: Any) -> dict:
    """Nastavení IPv6 z formuláře → uložená podoba."""
    if not isinstance(v, dict):
        return {"mode": "off"}
    mode = v.get("mode") or "off"
    if mode not in MODES:
        raise Ipv6Error("IPv6: vypnuto, prefix od poskytovatele (DHCPv6-PD) nebo pevně")
    out: dict[str, Any] = {"mode": mode}
    if mode == "pd":
        out["request_address"] = bool(v.get("request_address"))
    if mode == "static":
        try:
            pfx = ipaddress.IPv6Network(str(v.get("prefix") or "").strip(), strict=True)
        except ValueError:
            raise Ipv6Error("IPv6: přidělený prefix ve tvaru 2001:db8:1200::/56") from None
        if not 48 <= pfx.prefixlen <= 64 or not pfx.is_global:
            raise Ipv6Error("IPv6: přidělený prefix musí být veřejný, délka /48 až /64")
        try:
            addr = ipaddress.IPv6Interface(str(v.get("address") or "").strip())
        except ValueError:
            raise Ipv6Error("IPv6: adresa linky ve tvaru 2001:db8::2/64") from None
        if not addr.ip.is_global:
            raise Ipv6Error("IPv6: adresa linky musí být veřejná")
        if addr.network.overlaps(pfx):
            raise Ipv6Error("IPv6: adresa linky nesmí ležet v přiděleném prefixu (ten je pro sítě)")
        try:
            gw = ipaddress.IPv6Address(str(v.get("gateway") or "").strip())
        except ValueError:
            raise Ipv6Error("IPv6: brána poskytovatele ve tvaru 2001:db8::1 nebo fe80::1") from None
        if not (gw.is_link_local or gw in addr.network):
            raise Ipv6Error("IPv6: brána musí být v síti linky nebo link-local (fe80::…)")
        out.update(prefix=str(pfx), address=str(addr), gateway=str(gw))
    return out


def model(gw: dict, w: dict, nets: list[dict], zones: dict, policies: list[dict]) -> dict | None:
    """Model IPv6 pro gwcfg.plan; None = nastavení brány IPv6 nezná (nespravuje se)."""
    v = gw.get("ipv6")
    if not isinstance(v, dict):
        return None
    on = v.get("mode") in ("pd", "static")
    dh = gw.get("dhcp") or {}
    vnets = [{"vid": n["vid"], "iface": n["iface"], "name": n["name"]} for n in nets
             if on and (dh.get(str(n["vid"])) or {}).get("ipv6", True) is not False]
    n64 = None
    if v.get("mode") == "static":
        n64 = 2 ** (64 - ipaddress.IPv6Network(v["prefix"]).prefixlen)
    return {**v, "client_if": w.get("iface"), "pppoe": w.get("mode") == "pppoe", "nets": vnets, "capacity": n64,
            "fw": fwmatrix.v6_lines(zones, policies)}


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _gw(v6: dict) -> str:
    g = v6["gateway"]
    return f"{g}%{v6['client_if']}" if ipaddress.IPv6Address(g).is_link_local else g


def client_line(v6: dict) -> str:
    req = "address,prefix" if v6.get("request_address") else "prefix"
    return (f"/ipv6 dhcp-client add interface={q(v6['client_if'])} request={req} pool-name={POOL} pool-prefix-length=64 "
            f'add-default-route=yes use-peer-dns=no comment="{WAN_COMMENT}" disabled=no')


def net_line(n: dict) -> str:
    return (f"/ipv6 address add address=::1/64 from-pool={POOL} interface={q(n['iface'])} advertise=yes "
            f'comment={q("mtc v6 v" + str(n["vid"]))}')


def config_lines(v6: dict | None) -> list[str]:
    """Bootstrap (převzetí): prefix a adresy sítí; firewall IPv6 je ve fwmatrix.render."""
    if not v6 or v6.get("mode") not in ("pd", "static"):
        return []
    L = ["# --- brana: IPv6 ---"]
    if v6["mode"] == "pd":
        L.append(client_line(v6))
        if not v6.get("pppoe"):
            L.append("/ipv6 settings set accept-router-advertisements=yes")
    else:
        L += [f'/ipv6 address add address={v6["address"]} interface={q(v6["client_if"])} advertise=no comment="{WAN_COMMENT}"',
              f'/ipv6 route add dst-address=::/0 gateway={q(_gw(v6))} comment="{WAN_COMMENT}"',
              f'/ipv6 pool add name={POOL} prefix={v6["prefix"]} prefix-length=64']
    L += [net_line(n) for n in v6["nets"]]
    L.append(":do { /ipv6 nd set [find default=yes] advertise-dns=yes } on-error={}")
    return L


_FW_KEYS = ("chain", "action", "connection-state", "protocol", "dst-port", "src-address", "in-interface-list",
            "out-interface-list")


def _fw_line(r: dict) -> str:
    parts = [f"{k}={q(str(r[k])) if k.endswith('list') else r[k]}" for k in _FW_KEYS if r.get(k) not in (None, "")]
    return f"/ipv6 firewall filter add {' '.join(parts)} comment={q(str(r.get('comment')))}"


def reconcile(inv: dict, v6: dict) -> tuple[list[tuple[str, str]], list[str]]:
    """(krok, návrat) jako gwcfg.reconcile."""
    pairs: list[tuple[str, str]] = []
    changes: list[str] = []
    mode = v6.get("mode")
    # firewall IPv6: sada mtc-fw: v6 … v pořadí; při rozdílu celá znovu
    cur_fw = [r for r in _rows(inv, "ipsix_fw_filter") if str(r.get("comment") or "").startswith(fwmatrix.V6_PREFIX)]
    want = [ln.rsplit('comment="', 1)[1].rstrip('"') for ln in v6["fw"]]
    if [str(r.get("comment")) for r in cur_fw] != want:
        pairs.append((f'/ipv6 firewall filter remove [find comment~"^{fwmatrix.V6_PREFIX}"]', ""))
        for ln in v6["fw"]:
            pairs.append((ln, ""))
        # návrat běží pozpátku: nová pravidla pryč, pak původní v původním pořadí
        for r in cur_fw:
            pairs.append(("", _fw_line(r)))
        pairs.append(("", f'/ipv6 firewall filter remove [find comment~"^{fwmatrix.V6_PREFIX}"]'))
        changes.append("firewall IPv6 podle matice zón (router jen ICMPv6, DHCPv6 a služby, z internetu nic)")
    clients = [r for r in _rows(inv, "ipsix_dhcp_client") if str(r.get("comment") or "") == WAN_COMMENT]
    pools = {str(r.get("name")): r for r in _rows(inv, "ipsix_pools")}
    addrs = [r for r in _rows(inv, "ipsix_addresses") if not _true(r.get("dynamic"))]
    routes = [r for r in _rows(inv, "ipsix_routes") if str(r.get("comment") or "") == WAN_COMMENT]
    wan_addr = [r for r in addrs if str(r.get("comment") or "") == WAN_COMMENT]
    # přepnutí režimu: nejdřív pryč, co k novému režimu nepatří
    if mode != "pd" and clients:
        pairs.append((f'/ipv6 dhcp-client remove [find comment="{WAN_COMMENT}"]', client_line({**v6, "client_if": clients[0].get("interface")})
                      if clients[0].get("interface") else ""))
        changes.append("IPv6: zrušit DHCPv6 klienta na lince")
    if mode != "static":
        if wan_addr:
            pairs.append((f'/ipv6 address remove [find comment="{WAN_COMMENT}"]', ""))
        if routes:
            pairs.append((f'/ipv6 route remove [find comment="{WAN_COMMENT}"]', ""))
        p = pools.get(POOL)
        if p is not None and not _true(p.get("dynamic")):
            pairs.append((f"/ipv6 pool remove [find name={POOL}]", ""))
    if mode == "pd":
        c = clients[0] if clients else None
        req = "address,prefix" if v6.get("request_address") else "prefix"
        if c is None:
            pairs.append((client_line(v6), f'/ipv6 dhcp-client remove [find comment="{WAN_COMMENT}"]'))
            changes.append(f"IPv6: DHCPv6 klient na {v6['client_if']} – prefix od poskytovatele půjde do poolu {POOL}")
        elif str(c.get("interface")) != v6["client_if"] or str(c.get("pool-name")) != POOL \
                or set(str(c.get("request") or "").split(",")) != set(req.split(",")):
            pairs.append((f'/ipv6 dhcp-client set [find comment="{WAN_COMMENT}"] interface={q(v6["client_if"])} '
                          f"request={req} pool-name={POOL} pool-prefix-length=64",
                          f'/ipv6 dhcp-client set [find comment="{WAN_COMMENT}"] interface={q(str(c.get("interface")))} '
                          f"request={c.get('request') or 'prefix'} pool-name={q(str(c.get('pool-name') or POOL))}"))
            changes.append("IPv6: změnit DHCPv6 klienta")
        st = next(iter(_rows(inv, "ipsix_settings")), None)
        if not v6.get("pppoe") and st is not None and str(st.get("accept-router-advertisements")) != "yes":
            pairs.append(("/ipv6 settings set accept-router-advertisements=yes",
                          f"/ipv6 settings set accept-router-advertisements={st.get('accept-router-advertisements') or 'yes-if-forwarding-disabled'}"))
            changes.append("IPv6: přijímat RA na lince (výchozí trasa od poskytovatele)")
    if mode == "static":
        a = wan_addr[0] if wan_addr else None
        if a is None:
            pairs.append((f'/ipv6 address add address={v6["address"]} interface={q(v6["client_if"])} advertise=no '
                          f'comment="{WAN_COMMENT}"', f'/ipv6 address remove [find comment="{WAN_COMMENT}"]'))
        elif str(a.get("address")) != v6["address"] or str(a.get("interface")) != v6["client_if"]:
            pairs.append((f'/ipv6 address set [find comment="{WAN_COMMENT}"] address={v6["address"]} interface={q(v6["client_if"])}',
                          f'/ipv6 address set [find comment="{WAN_COMMENT}"] address={a.get("address")} '
                          f'interface={q(str(a.get("interface")))}'))
        r = routes[0] if routes else None
        if r is None:
            pairs.append((f'/ipv6 route add dst-address=::/0 gateway={q(_gw(v6))} comment="{WAN_COMMENT}"',
                          f'/ipv6 route remove [find comment="{WAN_COMMENT}"]'))
        elif str(r.get("gateway")) != _gw(v6):
            pairs.append((f'/ipv6 route set [find comment="{WAN_COMMENT}"] gateway={q(_gw(v6))}',
                          f'/ipv6 route set [find comment="{WAN_COMMENT}"] gateway={q(str(r.get("gateway")))}'))
        p = pools.get(POOL)
        if p is None:
            pairs.append((f"/ipv6 pool add name={POOL} prefix={v6['prefix']} prefix-length=64", f"/ipv6 pool remove [find name={POOL}]"))
        elif str(p.get("prefix")) != v6["prefix"]:
            pairs.append((f"/ipv6 pool set [find name={POOL}] prefix={v6['prefix']} prefix-length=64",
                          f"/ipv6 pool set [find name={POOL}] prefix={p.get('prefix')}"))
        if a is None or r is None or p is None:
            changes.append(f"IPv6: pevně {v6['address']}, brána {v6['gateway']}, prefix {v6['prefix']} pro sítě")
    # adresy sítí z poolu (SLAAC)
    have = {str(r.get("comment")): r for r in addrs if str(r.get("comment") or "").startswith("mtc v6 v")}
    want_c = {f"mtc v6 v{n['vid']}": n for n in v6["nets"]}
    for c, n in want_c.items():
        r = have.get(c)
        if r is None:
            pairs.append((net_line(n), f"/ipv6 address remove [find comment={q(c)}]"))
            changes.append(f"IPv6: síť {n['name']} dostane /64 z prefixu (SLAAC)")
        elif str(r.get("interface")) != n["iface"] or str(r.get("from-pool") or POOL) != POOL:
            pairs.append((f"/ipv6 address remove [find comment={q(c)}]", ""))
            pairs.append((net_line(n), f"/ipv6 address remove [find comment={q(c)}]"))
    for c in sorted(set(have) - set(want_c)):
        pairs.append((f"/ipv6 address remove [find comment={q(c)}]", ""))
        changes.append(f"IPv6: síť {c.rsplit('v', 1)[1]} bez IPv6")
    if mode in ("pd", "static"):
        nd = next((r for r in _rows(inv, "ipsix_nd") if _true(r.get("default"))), None)
        if nd is not None and not _true(nd.get("advertise-dns")):
            pairs.append(("/ipv6 nd set [find default=yes] advertise-dns=yes", "/ipv6 nd set [find default=yes] advertise-dns=no"))
    return pairs, changes


def status(inv: dict, v6: dict | None) -> dict:
    """Pro formulář brány: prefix od poskytovatele, stav klienta, adresy sítí."""
    c = next((r for r in _rows(inv, "ipsix_dhcp_client") if str(r.get("comment") or "") == WAN_COMMENT), None)
    nets = {}
    for r in _rows(inv, "ipsix_addresses"):
        cm = str(r.get("comment") or "")
        if cm.startswith("mtc v6 v"):
            nets[cm.rsplit("v", 1)[1]] = str(r.get("address") or "")
    pfx = str((c or {}).get("prefix") or "").split(",")[0].strip() or None
    if (v6 or {}).get("mode") == "static":
        pfx = v6.get("prefix")
    return {"client": (c or {}).get("status"), "prefix": pfx, "nets": nets}
