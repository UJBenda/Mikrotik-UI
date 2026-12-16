"""Internet links and routing on the gateway: how it is set up today (read-only from the inventory).

From the gateway inventory it assembles:

- **links** (`wans`) – interfaces with a default route, DHCP / PPPoE client or member of the WAN interface list; kind,
  address, provider gateway, state;
- **link selection method** (`mode`) – single link, failover by distance, load balancing (equal distance, PCC);
- **link monitoring** – check-gateway, recursive route via a remote target, Netwatch probes with a script;
- **who goes where** (`policies`) – routing rules and marks from mangle → table → order of links in it;
- **findings** (`findings`) – what in the configuration does not work the way it looks (backup without monitoring, a
  link without NAT, replies to forwarded ports leaving via another link, FastTrack bypassing marks…).

Sends nothing to the device. The inventory reads only static routes and default routes (dynamic from DHCP/PPPoE),
not connected networks or BGP – the table can have thousands of rows.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from .firewall import _rows, _true

SECTIONS = ["interfaces", "addresses", "if_lists", "if_list_members", "routes_default", "routes_static",
            "routing_tables", "routing_rules", "fw_mangle", "fw_filter", "fw_nat", "dhcp_client", "dhcp_client_tables",
            "pppoe_client", "pppoe_client_tables", "netwatch", "dns"]
TUNNELS = {"wg", "wireguard", "sstp-out", "ovpn-out", "l2tp-out", "pptp-out", "gre", "ipip", "eoip"}
ACTS = {"route", "interface", "firewall", "script"}     # a probe script that can switch the link
SEV = {"critical": 0, "warning": 1, "info": 2}


def _ip(v: Any):
    try:
        return ipaddress.ip_address(str(v).split("%")[0].strip())
    except ValueError:
        return None


def _net(v: Any):
    try:
        return ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return None


def _int(v: Any, default: int = 1) -> int:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return default


def _on(r: dict) -> bool:
    return not _true(r.get("disabled")) and not _true(r.get("invalid"))


class _Inv:
    """A view of the inventory: interfaces, addresses, interface lists and static routes at hand."""

    def __init__(self, inv: dict):
        self.inv = inv
        self.types = {str(i.get("name")): str(i.get("type") or "") for i in _rows(inv, "interfaces") if i.get("name")}
        self.running = {str(i.get("name")): _true(i.get("running")) for i in _rows(inv, "interfaces") if i.get("name")}
        self.addrs: dict[str, list] = {}
        for a in _rows(inv, "addresses"):
            if _on(a) and a.get("interface"):
                try:
                    self.addrs.setdefault(str(a["interface"]), []).append(ipaddress.ip_interface(str(a.get("address"))))
                except ValueError:
                    pass
        self.remote = {str(a.get("interface")): str(a.get("network")) for a in _rows(inv, "addresses")
                       if _on(a) and a.get("interface") and str(a.get("address", "")).endswith("/32") and a.get("network")}
        self.lists: dict[str, set[str]] = {}
        for m in _rows(inv, "if_list_members"):
            if _on(m) and m.get("list") and m.get("interface"):
                self.lists.setdefault(str(m["list"]), set()).add(str(m["interface"]))
        self.statics = [r for r in _rows(inv, "routes_static") if _on(r)]
        self.dhcp = {str(d.get("interface")): d for d in _rows(inv, "dhcp_client") if _on(d) and d.get("interface")}
        self.dhcp_tables = {str(d.get("interface")): d for d in _rows(inv, "dhcp_client_tables") if d.get("interface")}
        self.pppoe = {str(p.get("name")): p for p in _rows(inv, "pppoe_client") if _on(p) and p.get("name")}
        self.pppoe_tables = {str(p.get("name")): p for p in _rows(inv, "pppoe_client_tables") if p.get("name")}

    def list_ifaces(self, name: Any) -> set[str]:
        n = str(name or "").lstrip("!")
        return set(self.lists.get(n, set()))

    def iface_of_ip(self, ip) -> str | None:
        """The interface in whose connected network the address lies (or the PPP peer)."""
        for iface, nets in self.addrs.items():
            if any(ip in n.network and n.network.prefixlen < n.max_prefixlen for n in nets):
                return iface
        for iface, peer in self.remote.items():
            if _ip(peer) == ip:
                return iface
        return None

    def resolve(self, route: dict, depth: int = 0) -> tuple[str | None, dict | None]:
        """The interface the route goes through, and the helper route it was resolved through recursively (or None)."""
        imm = str(route.get("immediate-gw") or "")
        gw = str(route.get("gateway") or "").split(",")[0].strip()
        via = None
        if "%" in gw:
            return gw.split("%", 1)[1], None
        ip = _ip(gw)
        if ip is None:
            return (gw or None), None                                   # the gateway is an interface name (pppoe-out1)
        iface = self.iface_of_ip(ip)
        if iface is None and depth < 3:
            # recursive route: the gateway is a remote target reached by another (static) route
            best = None
            for r in self.statics:
                n = _net(r.get("dst-address"))
                if n is None or ip not in n or n.prefixlen == 0 or str(r.get("routing-table") or "main") != "main":
                    continue
                if best is None or n.prefixlen > _net(best.get("dst-address")).prefixlen:
                    best = r
            if best is not None:
                via = best
                iface, _ = self.resolve(best, depth + 1)
        if iface is None and "%" in imm:
            iface = imm.split("%", 1)[1]
        return iface, via


def _kind(v: _Inv, iface: str) -> str:
    t = v.types.get(iface, "")
    if iface in v.pppoe or t == "pppoe-out":
        return "pppoe"
    if iface in v.dhcp:
        return "dhcp"
    if t == "lte":
        return "lte"
    if t in TUNNELS:
        return "tunnel"
    return "static"


def _covers(rule: dict, iface: str, v: _Inv, direction: str) -> bool:
    """Does the rule (NAT, mangle) apply to traffic on the interface? direction = "in" / "out"."""
    one, lst = rule.get(f"{direction}-interface"), rule.get(f"{direction}-interface-list")
    if one:
        neg = str(one).startswith("!")
        return (str(one).lstrip("!") == iface) != neg
    if lst:
        neg = str(lst).startswith("!")
        name = str(lst).lstrip("!")
        hit = name == "all" or iface in v.list_ifaces(name)
        return hit != neg
    return True


WHO_KEYS = ("src-address", "src-address-list", "in-interface", "in-interface-list", "interface", "routing-mark",
            "connection-mark", "dst-address", "dst-address-list", "dst-address-type", "protocol", "dst-port",
            "per-connection-classifier")


def _who(r: dict) -> str:
    """Which traffic the rule concerns – conditions as RouterOS writes them (independent of the UI language)."""
    return " ".join(f"{k}={r[k]}" for k in WHO_KEYS if r.get(k)) or "*"


def _is_local_dst(r: dict, local: list) -> bool:
    """Does the rule exclude traffic to internal networks (dst-address-type=!local, dst-address=!…, a list with !)?"""
    if str(r.get("dst-address-type") or "").startswith("!"):
        return True
    d = str(r.get("dst-address") or "")
    if d.startswith("!"):
        return True
    if r.get("dst-address-list"):
        return True                 # only listed destinations (or everything except the list of internal networks)
    n = _net(d)
    return n is not None and n.prefixlen > 0 and not any(n.overlaps(x) for x in local)


def analyze(inv: dict) -> dict | None:
    """Analysis of the gateway's links and routing. None = no routes in the inventory (the device has not been read yet)."""
    if "routes_default" not in inv and "dhcp_client" not in inv:
        return None
    v = _Inv(inv)
    findings: list[dict] = []

    def add(code: str, sev: str, text: str, **ref: Any) -> None:
        findings.append({"code": code, "severity": sev, "text": text, **ref})

    # --- default routes per table --------------------------------------------------------------------------
    defaults: list[dict] = []
    for r in _rows(inv, "routes_default"):
        if not _on(r) or str(r.get("comment") or "") == "mtc mgmt":
            continue
        iface, via = v.resolve(r)
        check = str(r.get("check-gateway") or "") or None
        if via is not None and via.get("check-gateway"):
            check = str(via.get("check-gateway"))
        defaults.append({"table": str(r.get("routing-table") or "main"), "wan": iface, "gateway": str(r.get("gateway") or ""),
                         "distance": _int(r.get("distance")), "active": _true(r.get("active")), "check": check,
                         "recursive": via is not None, "probe": str(via.get("dst-address")).split("/")[0] if via else None,
                         "dynamic": _true(r.get("dynamic")), "comment": r.get("comment") or None})
    defaults.sort(key=lambda d: (d["table"] != "main", d["table"], d["distance"], not d["active"]))

    # --- linky -------------------------------------------------------------------------------------------------
    names: list[str] = []
    def take(i: Any) -> None:
        if i and str(i) not in names:
            names.append(str(i))
    for d in defaults:
        if d["table"] == "main":
            take(d["wan"])
    for d in defaults:
        take(d["wan"])
    for i, c in v.dhcp.items():
        if str(c.get("add-default-route", "yes")) != "no":
            take(i)
    for i in v.pppoe:
        take(i)
    for lst, members in v.lists.items():
        if lst.upper() == "WAN":
            for i in sorted(members):
                take(i)
    wans: list[dict] = []
    for name in names:
        kind = _kind(v, name)
        dh = v.dhcp.get(name, {})
        pp = v.pppoe.get(name, {})
        addr = next((str(a.ip) for a in v.addrs.get(name, [])), None) or (str(dh.get("address") or "").split("/")[0] or None)
        gw = dh.get("gateway") or v.remote.get(name) or next((d["gateway"].split("%")[0] for d in defaults
                                                              if d["wan"] == name and not d["recursive"]), None)
        up = v.running.get(name, True)
        if kind == "dhcp" and dh.get("status") and dh.get("status") != "bound":
            up = False
        if kind == "pppoe" and pp and not _true(pp.get("running", "true")):
            up = False
        tables = v.dhcp_tables.get(name, {}).get("default-route-tables") or v.pppoe_tables.get(name, {}).get("default-route-tables")
        wans.append({"name": name, "kind": kind, "port": pp.get("interface") or name, "address": addr,
                     "gateway": str(gw) if gw else None, "up": bool(up), "dhcp": dh.get("status"),
                     "route_tables": str(tables) if tables and str(tables) not in ("default", "main") else None,
                     "dhcp_check": v.dhcp_tables.get(name, {}).get("check-gateway") or None})
    wan_names = {w["name"] for w in wans}

    # --- main table: where traffic goes without rules -----------------------------------------------------------
    main = [d for d in defaults if d["table"] == "main" and d["wan"]]
    main_wans: list[str] = []
    for d in main:
        if d["wan"] not in main_wans:
            main_wans.append(d["wan"])
    active = next((d["wan"] for d in main if d["active"]), None)
    pcc = [i for i, r in enumerate(_rows(inv, "fw_mangle")) if _on(r) and r.get("per-connection-classifier")]
    if not main_wans:
        mode = "none"
    elif len(main_wans) == 1:
        mode = "single"
    else:
        best = min(d["distance"] for d in main)
        mode = "balance" if len({d["wan"] for d in main if d["distance"] == best}) > 1 else "failover"
    if pcc and len(wan_names) > 1:
        mode = "balance"

    # --- sondy Netwatch --------------------------------------------------------------------------------------
    rules = _rows(inv, "routing_rules")
    tables_def: dict[str, list[dict]] = {}
    for d in defaults:
        tables_def.setdefault(d["table"], []).append(d)

    def table_wan(t: str) -> str | None:
        rows = [d for d in tables_def.get(t, []) if d["wan"]]
        return rows[0]["wan"] if rows else None

    probes = []
    for i, n in enumerate(_rows(inv, "netwatch")):
        host = str(n.get("host") or "")
        ip = _ip(host)
        pinned, wan = None, None
        src = _ip(n.get("src-address"))
        if src is not None:
            wan = next((iface for iface, nets in v.addrs.items() if any(a.ip == src for a in nets)), None)
            pinned = "src" if wan else None
        if wan is None and ip is not None and v.iface_of_ip(ip):
            wan, pinned = v.iface_of_ip(ip), "connected"            # target in a connected network (provider gateway)
        if wan is None and ip is not None:
            for r in v.statics:
                dn = _net(r.get("dst-address"))
                if dn is not None and dn.prefixlen == dn.max_prefixlen and ip in dn and str(r.get("routing-table") or "main") == "main":
                    wan, _ = v.resolve(r)
                    pinned = "route" if wan else None
                    break
        if wan is None and ip is not None:
            for r in rules:
                dn = _net(r.get("dst-address"))
                if _on(r) and dn is not None and ip in dn and not r.get("src-address") and not r.get("interface") \
                        and not r.get("routing-mark") and r.get("table"):
                    wan = table_wan(str(r["table"]))
                    pinned = "rule" if wan else None
                    break
        scripts = n.get("scripts") if isinstance(n.get("scripts"), dict) else {}
        acts = sorted({t for lst in scripts.values() for t in lst} & ACTS)
        probes.append({"index": i, "name": n.get("name") or n.get("comment") or host, "host": host,
                       "type": n.get("type") or "simple", "status": n.get("status"), "since": n.get("since"),
                       "loss": n.get("loss-percent"), "rtt": n.get("rtt-avg"), "disabled": _true(n.get("disabled")),
                       "wan": wan if wan in wan_names else None, "pinned": pinned,
                       # a target in an internal network (server, printer) does not measure any internet link
                       "internal": pinned == "connected" and wan not in wan_names, "acts": acts,
                       "scripts": {k: list(x) for k, x in scripts.items()}})
    live_probes = [p for p in probes if not p["disabled"]]

    # --- link monitoring in the main table ---------------------------------------------------------------------------
    for w in wans:
        mine = [d for d in main if d["wan"] == w["name"]]
        rec = next((d for d in mine if d["recursive"] and d["check"]), None)
        gwc = next((d for d in mine if d["check"] and not d["recursive"]), None)
        nw = [p for p in live_probes if p["wan"] == w["name"] and p["acts"]]
        if rec:
            w["watch"], w["watch_target"] = "recursive", rec["probe"]
        elif nw:
            w["watch"], w["watch_target"] = "netwatch", nw[0]["host"]
        elif gwc or w["dhcp_check"]:
            w["watch"], w["watch_target"] = "gateway", w["gateway"]
        else:
            w["watch"], w["watch_target"] = ("link" if mine else None), None
        w["distance"] = mine[0]["distance"] if mine else None
        w["role"] = ("active" if w["name"] == active else "backup") if mine else "other"

    if mode == "failover":
        prim = main_wans[0]
        pw = next(w for w in wans if w["name"] == prim)
        unpinned = [p for p in live_probes if p["acts"] and p["wan"] is None and not p["internal"]]
        if pw["watch"] == "link" and unpinned:
            p = unpinned[0]
            add("probe_unpinned", "warning",
                f"Sonda {p['name']} ({p['host']}) přepíná linky, ale měří tou linkou, která je zrovna aktivní. "
                f"Po přepnutí na zálohu začne měřit zálohu a hlavní linka se „uzdraví“, i když dál nefunguje.",
                probe=p["index"])
        elif pw["watch"] == "link":
            backup = main_wans[1]
            add("no_watch", "warning",
                f"Záloha {backup} převezme provoz jen při úplném výpadku linky {prim} (rozhraní dole nebo bez adresy). "
                f"Když u poskytovatele přestane fungovat internet a linka zůstane nahoře, provoz zůstane na {prim}.",
                wan=prim)
        elif pw["watch"] == "gateway":
            add("gateway_only", "info",
                f"Linka {prim} se hlídá jen dotazem na bránu poskytovatele ({pw['gateway'] or '?'}). "
                f"Výpadek dál v jeho síti tím nepoznáte.", wan=prim)
    if mode == "balance" and not pcc:
        add("ecmp", "info",
            f"Provoz se dělí mezi linky {', '.join(main_wans)} (stejná vzdálenost výchozích tras). "
            f"Jedno spojení zůstane na jedné lince, ale různá spojení téhož počítače můžou odejít z různých adres.")

    # --- NAT on links ---------------------------------------------------------------------------------------
    nat = [(i, r) for i, r in enumerate(_rows(inv, "fw_nat")) if _on(r) and r.get("chain") == "srcnat"
           and r.get("action") in ("masquerade", "src-nat") and not str(r.get("src-address-list") or "").startswith("!")]
    for w in wans:
        hits = [i for i, r in nat if _covers(r, w["name"], v, "out")]
        w["nat"] = hits
        if not hits and w["kind"] != "tunnel" and (len(wans) > 1 or w["role"] == "active"):
            # a single link with a non-public address may be routed (the provider's router does NAT) – only a warning
            routed = len(wans) == 1 and (_ip(w["address"]) is None or not _ip(w["address"]).is_global)
            add("no_nat", "critical" if w["role"] in ("active", "backup") and not routed else "warning",
                f"Na lince {w['name']} chybí překlad adres (maškaráda). Provoz z vnitřní sítě, který tudy odejde, "
                f"nedostane odpověď.", wan=w["name"])

    # --- who goes where: rules and marks ---------------------------------------------------------------------
    tables = {str(t.get("name")): t for t in _rows(inv, "routing_tables") if t.get("name")}
    local = [a.network for nets in v.addrs.values() for a in nets if a.network.prefixlen < a.network.max_prefixlen
             and not a.ip.is_global]

    def path(t: str) -> list[dict]:
        seen, out = set(), []
        for d in tables_def.get(t, []):
            if d["wan"] and d["wan"] not in seen:
                seen.add(d["wan"])
                out.append({"wan": d["wan"], "distance": d["distance"], "active": d["active"]})
        return out

    def table_ok(t: str, where: dict) -> bool:
        if t == "main":
            return True
        tb = tables.get(t)
        if tb is None and "routing_tables" in inv:
            add("table_missing", "warning", f"Pravidlo posílá provoz do tabulky {t}, která na bráně neexistuje.", **where)
            return False
        if tb is not None and not _true(tb.get("fib", "true")):
            add("table_no_fib", "warning",
                f"Tabulka {t} nemá zapnuté fib, takže se podle ní nesměruje – pravidlo, které do ní posílá provoz, "
                f"nemá žádný účinek.", **where)
            return False
        return True

    policies: list[dict] = []
    for i, r in enumerate(rules):
        if not _on(r) or not r.get("table") and r.get("action") not in ("drop", "unreachable"):
            continue
        t = str(r.get("table") or "")
        action = str(r.get("action") or "lookup")
        where = {"section": "routing_rules", "index": i}
        pol = {"kind": "rule", "index": i, "who": _who(r), "table": t or None, "action": action,
               "path": path(t) if t else [], "fallback": action == "lookup" and t != "main", "comment": r.get("comment") or None}
        policies.append(pol)
        if action in ("drop", "unreachable") or not table_ok(t, where) or t == "main":
            continue
        has_local_rule = any(_on(x) and str(x.get("table") or "") == "main" and _net(x.get("dst-address"))
                             and any(_net(x.get("dst-address")).overlaps(n) for n in local) for x in rules[:i])
        if pol["path"] and not has_local_rule and not _is_local_dst(r, local) and (r.get("src-address") or r.get("interface")):
            add("local_in_table", "warning",
                f"Provoz „{pol['who']}“ hledá cestu jen v tabulce {t}, kde nejsou vnitřní sítě. "
                f"Spojení do ostatních vnitřních sítí (VLAN) proto odejdou do internetu – chybí pravidlo pro vnitřní "
                f"cíle před ním.", **where)
        if not pol["path"]:
            if action == "lookup-only-in-table":
                add("table_empty", "critical",
                    f"Provoz „{pol['who']}“ smí jen do tabulky {t}, ale v ní není výchozí trasa – nemá internet.", **where)
            else:
                add("table_unused", "info",
                    f"Tabulka {t} nemá výchozí trasu, takže provoz „{pol['who']}“ jde stejně podle hlavní tabulky.",
                    **where)
        elif action == "lookup-only-in-table" and len(pol["path"]) == 1:
            add("no_backup", "info",
                f"Provoz „{pol['who']}“ jde jen přes {pol['path'][0]['wan']} (tabulka {t}). Když tato linka vypadne, "
                f"nemá internet – v tabulce není záloha.", **where)

    mangle = _rows(inv, "fw_mangle")
    marks: list[str] = []
    for i, r in enumerate(mangle):
        if not _on(r) or r.get("action") != "mark-routing" or not r.get("new-routing-mark"):
            continue
        t = str(r["new-routing-mark"])
        marks.append(t)
        where = {"section": "fw_mangle", "index": i}
        only = any(_on(x) and str(x.get("routing-mark") or "") == t and x.get("action") == "lookup-only-in-table"
                   for x in rules)
        pol = {"kind": "mangle", "index": i, "who": _who(r), "table": t, "action": "lookup-only-in-table" if only else "lookup",
               "path": path(t), "fallback": not only, "chain": r.get("chain"), "comment": r.get("comment") or None}
        policies.append(pol)
        if not table_ok(t, where):
            continue
        if pol["path"] and str(r.get("chain")) == "prerouting" and not _is_local_dst(r, local) and not r.get("connection-mark"):
            add("local_in_table", "warning",
                f"Značka {t} („{pol['who']}“) platí i pro provoz do vnitřních sítí. Značka má přednost před "
                f"připojenými sítěmi, takže spojení mezi VLAN odejdou do internetu – vynechte vnitřní cíle "
                f"(dst-address-type=!local nebo seznam vnitřních sítí).", **where)
        if not pol["path"] and only:
            add("table_empty", "critical",
                f"Provoz se značkou {t} smí jen do tabulky {t}, ale v ní není výchozí trasa – nemá internet.", **where)

    # FastTrack skips mangle: marked connections follow the main table after the first packets
    if marks:
        ft = [i for i, r in enumerate(_rows(inv, "fw_filter")) if _on(r) and r.get("action") == "fasttrack-connection"
              and str(r.get("connection-mark") or "") not in ("no-mark",)]
        if ft:
            add("fasttrack_marks", "warning",
                f"FastTrack (pravidlo filtru {ft[0]}) obchází mangle. Zrychlená spojení přestanou dostávat značky "
                f"pro směrování ({', '.join(sorted(set(marks)))}) a půjdou podle hlavní tabulky. Omezte FastTrack "
                f"na spojení bez značky (connection-mark=no-mark), nebo směrujte routovacími pravidly.",
                section="fw_filter", index=ft[0])

    # Forwarded ports on a link that is not active: the reply must leave via the same link
    if len(wans) > 1 and active:
        conn_marked = {w for w in wan_names
                       if any(_on(r) and r.get("action") == "mark-connection" and (r.get("in-interface") or r.get("in-interface-list"))
                              and _covers(r, w, v, "in") for r in mangle)}
        dst = [(i, r) for i, r in enumerate(_rows(inv, "fw_nat")) if _on(r) and r.get("chain") == "dstnat"
               and r.get("action") in ("dst-nat", "netmap") and (r.get("in-interface") or r.get("in-interface-list")
                                                                  or r.get("dst-address-type") == "local")]
        for w in wans:
            if w["name"] == active or w["name"] in conn_marked:
                continue
            hit = next((i for i, r in dst if _covers(r, w["name"], v, "in")), None)
            if hit is not None:
                add("reply_path", "warning",
                    f"Přesměrování portů přijímá spojení i na lince {w['name']}, ale odpovědi odejdou aktivní linkou "
                    f"{active}. Spojení zvenku přes {w['name']} proto nefungují – chybí značka spojení podle "
                    f"příchozí linky.", section="fw_nat", index=hit, wan=w["name"])

    # --- DNS a sondy --------------------------------------------------------------------------------------------
    dns = next(iter(_rows(inv, "dns")), {})
    static_dns = [x for x in str(dns.get("servers") or "").split(",") if x.strip()]
    if len(wans) > 1 and not static_dns:
        peer = [w["name"] for w in wans if _true(v.dhcp.get(w["name"], {}).get("use-peer-dns", "yes")) and w["kind"] == "dhcp"
                or _true(v.pppoe.get(w["name"], {}).get("use-peer-dns", "no")) and w["kind"] == "pppoe"]
        if len(peer) == 1:
            add("peer_dns", "info",
                f"Router bere DNS servery jen od poskytovatele linky {peer[0]}. Po přepnutí na jinou linku nemusí "
                f"odpovídat – zvažte veřejné DNS servery v nastavení DNS.", wan=peer[0])
    dns_ips = {x.strip() for x in static_dns + str(dns.get("dynamic-servers") or "").split(",") if x.strip()}
    for p in live_probes:
        if p["acts"] and p["host"] in dns_ips and p["pinned"]:
            add("probe_is_dns", "info",
                f"Cíl sondy {p['name']} ({p['host']}) je zároveň DNS server routeru. Trasa, která sondu drží na jedné "
                f"lince, tam drží i dotazy DNS.", probe=p["index"])

    # --- state: link out of service -----------------------------------------------------------------------------
    for w in wans:
        if not w["up"] and w["role"] in ("active", "backup"):
            sev = "warning" if w["role"] == "active" else "info"
            if active and active != w["name"]:
                add("wan_down", sev, f"Linka {w['name']} je teď mimo provoz, provoz jde přes {active}.", wan=w["name"])
            else:
                add("wan_down", sev, f"Linka {w['name']} je teď mimo provoz.", wan=w["name"])

    findings.sort(key=lambda f: SEV[f["severity"]])
    return {"wans": wans, "mode": mode, "active": active, "order": main_wans, "pcc": pcc, "defaults": defaults,
            "policies": policies, "probes": probes, "findings": findings,
            "partial": [s for s in ("routes_static", "routing_rules", "fw_mangle", "netwatch") if s not in inv]}
