"""Multiple internet links by scenario (mockups 41–43): A main + backup, B load balancing, C networks by link, plus
servers with a fixed link.

The controller generates the gateway configuration from the scenario; the gateway then decides by itself (failover
works even without the controller):
- each link has its own routing table `mtc-wanN` with a default route via the link and the other links below it as
  backup; in the main table the links are by order (distance),
- internet monitoring: Netwatch (ICMP) to targets reserved for the link; the target has a /32 route via its link and a
  blackhole below it – so the probe never measures via another link (works for PPPoE and DHCP without a fixed gateway too),
- the `mtc-wan` script (scheduler every 10 s) disables a link whose probes are all down (routes `mtc-wan wanN dflt`),
  drops connections translated to its address and logs `mtc-wan: wanN down`; it enables it again once the probes keep
  answering for the set time (`mtc-wan: wanN up`). The state is in the configuration (disabled routes) and survives a restart,
- B: PCC connection marks (by client address or connection) with weights, C: routing rules by source network,
  servers: a mark by the incoming link (replies via the same link) and outgoing ports only via the fixed link.
Everything the controller creates has a comment starting with `mtc-wan`; the links' DHCP/PPPoE clients stop adding
their own default route, manual default routes in the main table are disabled with the comment `mtc-wan-off …` –
revert restores everything. None of this has been verified on a real gateway with multiple links yet.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any

from . import routeros
from .firewall import _rows, _true
from .routeros import q, q_source
from .wanconf import analyze

SCENARIOS = ("A", "B", "C")
ROLES = ("main", "lb", "backup", "off")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@/:+-]{0,62}$")
LABEL_RE = re.compile(r"^[^\x00-\x1f\"\\$?]{0,40}$")
# public probe targets per link (secondary addresses of public DNS – clients usually do not use them as DNS;
# the /32 route via the link applies to all traffic to the target)
TARGETS = [["1.0.0.1", "8.8.4.4"], ["149.112.112.112", "208.67.220.220"], ["94.140.15.15", "1.0.0.2"],
           ["9.9.9.10", "208.67.222.220"], ["1.0.0.3", "94.140.14.15"]]
PUBLIC_DNS = "1.1.1.1,9.9.9.9"
DEFAULTS = {"scenario": "A", "links": [], "probe": {"loss": 60, "back": 180}, "split": "src", "lb_nets": [],
            "nets": [], "servers": [], "public_dns": False}
LIMITS = {"A": (2, 3), "B": (2, 4), "C": (2, 3)}


class ScenarioError(ValueError):
    pass


def _ip4(v: Any) -> ipaddress.IPv4Address:
    try:
        a = ipaddress.IPv4Address(str(v).strip())
    except ValueError as e:
        raise ScenarioError(f"neplatná IPv4 adresa: {v}") from e
    return a


def _net4(v: Any) -> ipaddress.IPv4Network:
    try:
        n = ipaddress.IPv4Network(str(v).strip(), strict=True)
    except ValueError as e:
        raise ScenarioError(f"neplatná podsíť: {v}") from e
    return n


def _int(v: Any, lo: int, hi: int, what: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ScenarioError(f"{what}: číslo {lo}–{hi}")
    return v


MIN_VERSION = (7, 12)     # :timestamp in the script, thr-loss-percent for the Netwatch ICMP probe


def detect(inv: dict, version: str | None = None) -> dict:
    """Gateway links and internal networks (for selection in the form and checking the scenario)."""
    a = analyze(inv) or {"wans": []}
    links = [{"iface": w["name"], "kind": w["kind"], "address": w["address"], "gateway": w["gateway"], "up": w["up"]}
             for w in a.get("wans", []) if w["kind"] != "tunnel"]
    have = {l["iface"] for l in links}
    # links that have no active default route now (the scenario disabled them during an outage, a client without its own route)
    for c in _rows(inv, "dhcp_client"):
        i = str(c.get("interface") or "")
        if i and i not in have and not _true(c.get("disabled")):
            links.append({"iface": i, "kind": "dhcp", "address": c.get("address"), "gateway": c.get("gateway"),
                          "up": str(c.get("status")) == "bound"})
            have.add(i)
    for c in _rows(inv, "pppoe_client"):
        i = str(c.get("name") or "")
        if i and i not in have and not _true(c.get("disabled")):
            links.append({"iface": i, "kind": "pppoe", "address": None, "gateway": None, "up": _true(c.get("running"))})
            have.add(i)
    for r in _rows(inv, "routes_static"):
        g = str(r.get("gateway") or "")
        if re.fullmatch(r"mtc-wan wan\d+ dflt", str(r.get("comment") or "")) and "%" in g:
            ip, i = g.split("%", 1)
            if i not in have:
                links.append({"iface": i, "kind": "static", "address": None, "gateway": ip, "up": False})
                have.add(i)
    wan = {w["name"] for w in a.get("wans", [])}
    local: list[str] = []
    for r in _rows(inv, "addresses"):
        if _true(r.get("disabled")) or str(r.get("interface") or "") in wan:
            continue
        try:
            n = ipaddress.ip_interface(str(r.get("address"))).network
        except ValueError:
            continue
        if n.version == 4 and n.prefixlen < 31 and n.is_private and str(n) not in local and not str(r.get("interface", "")).startswith("mtc"):
            local.append(str(n))
    tunnels = []
    wg = {str(w.get("name")): w for w in _rows(inv, "wg") if not _true(w.get("disabled"))}
    for name, w in wg.items():
        nets = []
        for r in _rows(inv, "addresses"):
            if str(r.get("interface")) == name and not _true(r.get("disabled")):
                try:
                    nets.append(str(ipaddress.ip_interface(str(r.get("address")))))
                except ValueError:
                    pass
        tunnels.append({"iface": name, "listen_port": str(w.get("listen-port") or ""), "addresses": nets,
                        "running": _true(w.get("running"))})
    bl = blockers(inv, a)
    m = re.match(r"(\d+)\.(\d+)", str(version or ""))
    if m and (int(m.group(1)), int(m.group(2))) < MIN_VERSION:
        bl.insert(0, f"RouterOS {version} je starší než {MIN_VERSION[0]}.{MIN_VERSION[1]} – nejdřív aktualizuj bránu")
    return {"links": links, "local": local, "blockers": bl, "tunnels": tunnels, "wg_known": "wg" in inv}


def blockers(inv: dict, a: dict | None = None) -> list[str]:
    """Own multi-link settings on the gateway that the scenario would break – the controller does not overwrite them."""
    a = a if a is not None else (analyze(inv) or {})
    out = []
    mine = lambda r: str(r.get("comment") or "").startswith("mtc")  # noqa: E731
    if any(not mine(r) and (r.get("new-routing-mark") or r.get("per-connection-classifier")) and not _true(r.get("disabled"))
           for r in _rows(inv, "fw_mangle")):
        out.append("na bráně jsou vlastní pravidla mangle se značkami pro směrování nebo PCC")
    if any(not mine(r) and not _true(r.get("disabled")) and str(r.get("table") or "main") != "main" for r in _rows(inv, "routing_rules")):
        out.append("na bráně jsou vlastní routovací pravidla do jiných tabulek")
    if any(not mine(n) and not _true(n.get("disabled")) and isinstance(n.get("scripts"), dict) and n["scripts"]
           for n in _rows(inv, "netwatch")):
        out.append("na bráně jsou sondy Netwatch se skripty (vlastní přepínání linek)")
    for r in _rows(inv, "routes_static"):
        if not mine(r) and not _true(r.get("disabled")) and str(r.get("routing-table") or "main") != "main":
            out.append("na bráně jsou vlastní trasy v jiných tabulkách než main")
            break
    for c in _rows(inv, "dhcp_client"):
        if c.get("has_script"):
            out.append(f"DHCP klient na {c.get('interface')} má vlastní skript – scénář ho potřebuje pro změnu brány")
    return out


def normalize(cfg: Any, det: dict) -> dict:
    """Checks and completes the scenario configuration by the gateway's links and networks. ScenarioError = an error for the user."""
    if not isinstance(cfg, dict):
        raise ScenarioError("konfigurace musí být objekt")
    sc = cfg.get("scenario")
    if sc not in SCENARIOS:
        raise ScenarioError("scénář A, B nebo C")
    known = {l["iface"]: l for l in det["links"]}
    links = []
    for i, l in enumerate(cfg.get("links") or []):
        if not isinstance(l, dict):
            raise ScenarioError("linka musí být objekt")
        iface = str(l.get("iface") or "")
        if iface not in known:
            raise ScenarioError(f"linka {iface or '?'} na bráně není (nebo je to tunel)")
        if any(x["iface"] == iface for x in links):
            raise ScenarioError(f"linka {iface} je zadaná dvakrát")
        role = l.get("role") or "main"
        if role not in ROLES:
            raise ScenarioError("role linky: main, lb, backup nebo off")
        label = str(l.get("name") or "").strip()
        if not LABEL_RE.fullmatch(label):
            raise ScenarioError("název linky: nejvýš 40 znaků bez uvozovek a řídicích znaků")
        x = {"iface": iface, "name": label, "role": role, "kind": known[iface]["kind"],
             "down": _int(l.get("down", 100), 1, 100000, "rychlost stahování (Mb/s)"),
             "up": _int(l.get("up", 20), 1, 100000, "rychlost odesílání (Mb/s)"),
             "weight": _int(l.get("weight", 1), 1, 10, "váha")}
        tg = l.get("targets") or TARGETS[min(i, len(TARGETS) - 1)]
        if not isinstance(tg, list) or not 1 <= len(tg) <= 3:
            raise ScenarioError("cíle sondy: 1–3 adresy na linku")
        x["targets"] = []
        for t in tg:
            a = _ip4(t)
            if not a.is_global:
                raise ScenarioError(f"cíl sondy {a} není veřejná adresa")
            x["targets"].append(str(a))
        links.append(x)
    active = [l for l in links if l["role"] != "off"]
    lo, hi = LIMITS[sc]
    if sc == "B":
        lb = [l for l in active if l["role"] == "lb"]
        if not lo <= len(lb) <= hi:
            raise ScenarioError(f"rozložení zátěže: {lo}–{hi} linky v rozložení")
        if len([l for l in active if l["role"] == "backup"]) > 1:
            raise ScenarioError("rozložení zátěže: nejvýš jedna záložní linka")
        if any(l["role"] == "main" for l in active):
            raise ScenarioError("u rozložení zátěže má linka roli „v rozložení“ nebo „záloha“")
        if sum(l["weight"] for l in lb) > 16:
            raise ScenarioError("součet vah nejvýš 16")
    else:
        if not lo <= len(active) <= hi:
            raise ScenarioError(f"scénář {sc}: {lo}–{hi} linky")
        if any(l["role"] == "lb" for l in active):
            raise ScenarioError("role „v rozložení“ jen u scénáře B")
    seen: set[str] = set()
    for l in active:
        for t in l["targets"]:
            if t in seen:
                raise ScenarioError(f"cíl sondy {t} je u dvou linek – každá linka potřebuje vlastní")
            seen.add(t)
    for l in active:
        k = known[l["iface"]]
        if k["kind"] in ("dhcp", "static") and not k.get("gateway"):
            raise ScenarioError(f"linka {l['iface']} nemá bránu poskytovatele (DHCP bez přidělené adresy?)")
    p = cfg.get("probe") or {}
    probe = {"loss": _int(p.get("loss", 60), 10, 100, "ztráta pro výpadek (%)"),
             "back": _int(p.get("back", 180), 30, 3600, "návrat po (s)")}
    local = [_net4(n) for n in det["local"]]

    def inside(n: ipaddress.IPv4Network) -> bool:
        return any(n.subnet_of(x) for x in local)

    split = cfg.get("split", "src")
    if split not in ("src", "conn"):
        raise ScenarioError("rozdělení: src nebo conn")
    lb_nets = []
    for n in cfg.get("lb_nets") or []:
        nn = _net4(n)
        if not inside(nn):
            raise ScenarioError(f"síť {nn} není vnitřní síť brány")
        lb_nets.append(str(nn))
    ifaces = {l["iface"] for l in active}
    nets = []
    for r in cfg.get("nets") or [] if sc == "C" else []:
        nn = _net4(r.get("net") if isinstance(r, dict) else None)
        if not inside(nn):
            raise ScenarioError(f"síť {nn} není vnitřní síť brány")
        if r.get("iface") not in ifaces:
            raise ScenarioError(f"síť {nn}: linka musí být jedna z aktivních linek")
        nets.append({"net": str(nn), "iface": r["iface"], "fallback": r.get("fallback", True) is not False})
    if len(nets) > 32:
        raise ScenarioError("nejvýš 32 sítí")
    servers = []
    for s in cfg.get("servers") or []:
        if not isinstance(s, dict):
            raise ScenarioError("server musí být objekt")
        ip = _ip4(s.get("ip"))
        if not any(ip in x for x in local):
            raise ScenarioError(f"server {ip} není ve vnitřní síti brány")
        if s.get("iface") not in ifaces:
            raise ScenarioError(f"server {ip}: pevná linka musí být jedna z aktivních linek")
        name = str(s.get("name") or "").strip()
        if not LABEL_RE.fullmatch(name):
            raise ScenarioError("název serveru: nejvýš 40 znaků")
        ports = []
        for part in str(s.get("out_ports") or "").replace(" ", "").split(","):
            if part:
                if not part.isdigit() or not 1 <= int(part) <= 65535:
                    raise ScenarioError(f"server {ip}: port {part}")
                ports.append(int(part))
        if len(ports) > 10:
            raise ScenarioError("nejvýš 10 odchozích portů na server")
        on_down = s.get("on_down", "wait")
        if on_down not in ("wait", "other"):
            raise ScenarioError("při výpadku: wait nebo other")
        servers.append({"name": name, "ip": str(ip), "iface": s["iface"], "out_ports": ports, "on_down": on_down,
                        "in_ports": str(s.get("in_ports") or "")[:60]})
    if len(servers) > 16:
        raise ScenarioError("nejvýš 16 serverů")
    out = {"scenario": sc, "links": links, "probe": probe, "split": split, "lb_nets": lb_nets, "nets": nets,
           "servers": servers, "public_dns": bool(cfg.get("public_dns"))}
    out["saver"] = _norm_saver(cfg.get("saver"), active, inside)
    out["inbound"] = _norm_inbound(cfg.get("inbound"), ifaces, local)
    out["services"] = _norm_services(cfg.get("services"), ifaces)
    out["vpn"] = _norm_vpn(cfg.get("vpn"), det, inside, ifaces)
    return out


DOMAIN_RE = re.compile(r"^(?=.{1,100}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def _ports(v: Any, what: str, n: int = 10) -> list[int]:
    out = []
    for part in str(v or "").replace(" ", "").split(","):
        if part:
            if not part.isdigit() or not 1 <= int(part) <= 65535:
                raise ScenarioError(f"{what}: port {part}")
            out.append(int(part))
    if len(out) > n:
        raise ScenarioError(f"{what}: nejvýš {n} portů")
    return out


def _norm_saver(v: Any, active: list[dict], inside: Any) -> dict | None:
    """D: economical backup – only selected networks via the backup link, optionally rate-limited."""
    if not v:
        return None
    if not isinstance(v, dict):
        raise ScenarioError("úsporná záloha musí být objekt")
    backup = [l["iface"] for l in active if l["role"] == "backup"]
    if v.get("iface") not in backup:
        raise ScenarioError("úsporná záloha: linka musí mít roli záloha")
    nets = []
    for n in v.get("nets") or []:
        nn = _net4(n)
        if not inside(nn):
            raise ScenarioError(f"síť {nn} není vnitřní síť brány")
        nets.append(str(nn))
    if not nets:
        raise ScenarioError("úsporná záloha: vyber aspoň jednu síť, která na zálohu smí")
    limit = v.get("limit") or 0
    if limit:
        limit = _int(limit, 1, 10000, "omezení rychlosti (Mb/s)")
    return {"iface": v["iface"], "nets": nets, "limit": limit}


def _norm_inbound(v: Any, ifaces: set, local: list) -> list[dict]:
    """E: port forwarding from outside to a server via the selected link (replies via the same link)."""
    out = []
    for r in v or []:
        if not isinstance(r, dict):
            raise ScenarioError("přesměrování musí být objekt")
        to = _ip4(r.get("to_ip"))
        if not any(to in x for x in local):
            raise ScenarioError(f"přesměrování: {to} není ve vnitřní síti brány")
        if r.get("iface") not in ifaces:
            raise ScenarioError(f"přesměrování na {to}: linka musí být jedna z aktivních linek")
        proto = r.get("proto") or "tcp"
        if proto not in ("tcp", "udp"):
            raise ScenarioError("protokol tcp nebo udp")
        ports = _ports(r.get("ports"), f"přesměrování na {to}")
        if not ports:
            raise ScenarioError(f"přesměrování na {to}: zadej porty")
        name = str(r.get("name") or "").strip()
        if not LABEL_RE.fullmatch(name):
            raise ScenarioError("název přesměrování: nejvýš 40 znaků")
        out.append({"name": name, "iface": r["iface"], "proto": proto, "ports": ports, "to_ip": str(to)})
    if len(out) > 16:
        raise ScenarioError("nejvýš 16 přesměrování")
    return out


def _norm_services(v: Any, ifaces: set) -> list[dict]:
    """F: services by destination (addresses, subnets, domain names) to the selected link."""
    out = []
    for r in v or []:
        if not isinstance(r, dict):
            raise ScenarioError("služba musí být objekt")
        name = str(r.get("name") or "").strip()
        if not name or not LABEL_RE.fullmatch(name):
            raise ScenarioError("název služby: 1–40 znaků")
        if r.get("iface") not in ifaces:
            raise ScenarioError(f"služba {name}: linka musí být jedna z aktivních linek")
        dst = []
        for x in str(r.get("dst") or "").replace(";", ",").replace(" ", ",").split(","):
            x = x.strip().lower()
            if not x:
                continue
            if "/" in x:
                nn = _net4(x)
                if not nn.is_global:
                    raise ScenarioError(f"služba {name}: {nn} není veřejná síť")
                dst.append(str(nn))
            elif re.fullmatch(r"[0-9.]+", x):
                a = _ip4(x)
                if not a.is_global:
                    raise ScenarioError(f"služba {name}: {a} není veřejná adresa")
                dst.append(str(a))
            elif DOMAIN_RE.fullmatch(x):
                dst.append(x)
            else:
                raise ScenarioError(f"služba {name}: {x} není adresa, podsíť ani doména")
        if not 1 <= len(dst) <= 20:
            raise ScenarioError(f"služba {name}: 1–20 cílů")
        out.append({"name": name, "iface": r["iface"], "dst": dst, "fallback": r.get("fallback", True) is not False})
    if len(out) > 16:
        raise ScenarioError("nejvýš 16 služeb")
    return out


def _norm_vpn(v: Any, det: dict, inside: Any, ifaces: set) -> dict | None:
    """G: two WireGuard tunnels to the headquarters, each over its own link; routes to the headquarters fail over by the probes in the tunnel."""
    if not v:
        return None
    if not isinstance(v, dict):
        raise ScenarioError("VPN musí být objekt")
    links = ifaces
    tun = {t["iface"]: t for t in det.get("tunnels", [])}
    rows = v.get("tunnels") or []
    if not isinstance(rows, list) or not 2 <= len(rows) <= 3:
        raise ScenarioError("VPN: 2–3 tunely")
    out_t: list[dict] = []
    for r in rows:
        if not isinstance(r, dict) or r.get("iface") not in tun:
            raise ScenarioError("VPN: tunel musí být rozhraní WireGuard na bráně")
        t = tun[r["iface"]]
        if any(x["iface"] == r["iface"] for x in out_t):
            raise ScenarioError(f"VPN: tunel {r['iface']} je zadaný dvakrát")
        if r.get("link") not in links:
            raise ScenarioError(f"VPN {r['iface']}: linka musí být jedna z aktivních linek")
        if any(x["link"] == r["link"] for x in out_t):
            raise ScenarioError("VPN: každý tunel musí jít jinou linkou")
        if not str(t.get("listen_port") or "").isdigit():
            raise ScenarioError(f"VPN {r['iface']}: tunel nemá port (listen-port)")
        probe = _ip4(r.get("probe"))
        nets = [ipaddress.ip_interface(a) for a in t["addresses"]]
        if not any(probe in n.network and probe != n.ip for n in nets):
            raise ScenarioError(f"VPN {r['iface']}: cíl sondy {probe} musí být druhý konec tunelu (adresa v jeho síti)")
        out_t.append({"iface": r["iface"], "link": r["link"], "probe": str(probe), "port": int(t["listen_port"])})
    remote = []
    for n in v.get("nets") or []:
        nn = _net4(n)
        if inside(nn) or nn.prefixlen == 0:
            raise ScenarioError(f"VPN: {nn} je vnitřní síť pobočky nebo celý internet")
        remote.append(str(nn))
    if not 1 <= len(remote) <= 16:
        raise ScenarioError("VPN: 1–16 sítí centrály")
    return {"tunnels": out_t, "nets": remote}


# --- configuration generation ------------------------------------------------------------------------------------

def _gw(link: dict, det_link: dict) -> str:
    """Route gateway: an interface (PPPoE, LTE) or a provider address bound to an interface (DHCP, static address)."""
    if link["kind"] in ("pppoe", "lte") or not det_link.get("gateway"):
        return link["iface"]
    return f"{det_link['gateway']}%{link['iface']}"


CLEANUP = """/system scheduler remove [find where name="mtc-wan"]
/system script remove [find where name="mtc-wan"]
/tool netwatch remove [find where comment~"^mtc-wan"]
/ip firewall mangle remove [find where comment~"^mtc-wan"]
/ip firewall filter remove [find where comment~"^mtc-wan"]
/ip firewall nat remove [find where comment~"^mtc-wan"]
/ip firewall address-list remove [find where comment~"^mtc-wan"]
/routing rule remove [find where comment~"^mtc-wan"]
/ip route remove [find where comment~"^mtc-wan "]
/routing table remove [find where comment="mtc-wan"]
/queue simple remove [find where comment="mtc-wan"]
"""


def eval_script(tags: list[tuple[str, str]], back: int) -> str:
    """The `mtc-wan` script: link down = all its probes down; back up only after `back` of answering."""
    backs = ";".join(f'"{t}"={back}' for t, _ in tags)
    ifcs = ";".join(f'"{t}"={q(i)}' for t, i in tags)
    return f"""# mtc-wan: vyhodnoceni linek (planovac kazdych 10 s), generuje controller
:global mtcWanOk
:if ([:typeof $mtcWanOk] != "array") do={{ :set mtcWanOk [:toarray ""] }}
:local back {{{backs}}}
:local ifc {{{ifcs}}}
:foreach l,b in=$back do={{
  :local alive false
  :foreach n in=[/tool netwatch find where comment=("mtc-wan " . $l)] do={{
    :if ([/tool netwatch get $n status] = "up") do={{ :set alive true }}
  }}
  :local off ([:len [/ip route find where comment=("mtc-wan " . $l . " dflt") and disabled=yes]] > 0)
  :if ($alive) do={{
    :if ($off) do={{
      :local t ($mtcWanOk->$l)
      :if ([:typeof $t] != "time") do={{
        :set ($mtcWanOk->$l) [:timestamp]
        :log info ("mtc-wan: " . $l . " odpovida, navrat za " . $b . " s")
      }} else={{
        :if (([:timestamp] - $t) >= [:totime ($b . "s")]) do={{
          /ip route enable [find where comment=("mtc-wan " . $l . " dflt")]
          :set ($mtcWanOk->$l) "-"
          :log warning ("mtc-wan: " . $l . " up")
        }}
      }}
    }}
  }} else={{
    :set ($mtcWanOk->$l) "-"
    :if (!$off) do={{
      /ip route disable [find where comment=("mtc-wan " . $l . " dflt")]
      :local a ""
      :do {{ :set a [/ip address get [:pick [find where interface=($ifc->$l) and disabled=no] 0] address] }} on-error={{}}
      :if ([:len $a] > 0) do={{
        :local ip [:pick $a 0 [:find $a "/"]]
        /ip firewall connection remove [find where reply-dst-address~("^" . $ip . ":")]
      }}
      /ip firewall connection remove [find where connection-mark=("mtc-" . $l)]
      /ip firewall connection remove [find where connection-mark=("mtc-" . $l . "s")]
      :log error ("mtc-wan: " . $l . " down")
    }}
  }}
}}
"""


def _masq_covered(inv: dict, iface: str) -> bool:
    lists = {str(m.get("list")) for m in _rows(inv, "if_list_members") if str(m.get("interface")) == iface and not _true(m.get("disabled"))}
    for r in _rows(inv, "fw_nat"):
        if _true(r.get("disabled")) or str(r.get("chain")) != "srcnat" or str(r.get("action")) not in ("masquerade", "src-nat"):
            continue
        if r.get("src-address") or r.get("src-address-list"):
            continue
        oi, ol = str(r.get("out-interface") or ""), str(r.get("out-interface-list") or "")
        if oi == iface or (ol and ol in lists):
            return True
    return False


def _active(cfg: dict) -> list[dict]:
    active = [l for l in cfg["links"] if l["role"] != "off"]
    if cfg["scenario"] == "B":     # order: links in the balancing, then backup
        active = [l for l in active if l["role"] == "lb"] + [l for l in active if l["role"] == "backup"]
    return active


def link_tables(tx: Any, site_id: Any) -> dict[str, str]:
    """Link interface → the table only via that link (`mtc-wanNs`), when the link scenario is deployed (s2s.py)."""
    cfg = (_stored(tx, site_id) or {}).get("config")
    if not isinstance(cfg, dict) or not cfg.get("links"):
        return {}
    try:
        return {l["iface"]: f"mtc-wan{i + 1}s" for i, l in enumerate(_active(cfg))}
    except (KeyError, TypeError):
        return {}


def generate(cfg: dict, inv: dict, original: dict | None = None, version: str | None = None) -> dict:
    """{apply, revert, summary, changes, warnings, original}. cfg has already passed normalize()."""
    det = detect(inv, version)
    dl = {l["iface"]: l for l in det["links"]}
    sc = cfg["scenario"]
    active = _active(cfg)
    tags = [(f"wan{i + 1}", l["iface"]) for i, l in enumerate(active)]
    vpn = cfg.get("vpn")
    if vpn:
        tags += [(f"vpn{i + 1}", t["iface"]) for i, t in enumerate(vpn["tunnels"])]
    remote = vpn["nets"] if vpn else []
    lan_dst = det["local"] + remote          # targets that do not go to the internet (internal networks, headquarters via VPN)
    tag = {l["iface"]: f"wan{i + 1}" for i, l in enumerate(active)}
    gw = {l["iface"]: _gw(l, dl[l["iface"]]) for l in active}
    # the original state of clients and DNS (captured at the first deployment, when nothing mtc-wan is on the gateway yet)
    if original is None:
        original = {"dhcp": {str(c.get("interface")): str(c.get("add-default-route") or "yes") for c in _rows(inv, "dhcp_client")
                             if str(c.get("interface")) in tag and not c.get("mtc_script")},
                    "pppoe": {str(c.get("name")): str(c.get("add-default-route") or "no") for c in _rows(inv, "pppoe_client")
                              if str(c.get("name")) in tag},
                    "dns": str(((inv.get("dns") or [{}])[0] if isinstance(inv.get("dns"), list) else inv.get("dns") or {}).get("servers") or "")}
    a: list[str] = [CLEANUP.rstrip()]
    changes: list[dict] = []
    warn: list[str] = []
    # 1) link clients without their own default route (the scenario manages routes), DHCP changes the route gateway by script
    for l in active:
        t = tag[l["iface"]]
        if l["kind"] == "dhcp":
            src = (f':if ($bound = 1) do={{ /ip route set [find where comment~"^mtc-wan {t} (dflt|probe)\\$"] '
                   f'gateway=($"gateway-address" . "%" . $interface) }}')
            a.append(f"/ip dhcp-client set [find where interface={q(l['iface'])}] add-default-route=no script={q_source(src)}")
        elif l["kind"] == "pppoe":
            a.append(f"/interface pppoe-client set [find where name={q(l['iface'])}] add-default-route=no")
    # 2) disable and mark manual default routes in the main table (revert enables them)
    a.append(':foreach r in=[/ip route find where dst-address="0.0.0.0/0" and routing-table="main" and dynamic=no '
             'and disabled=no and !(comment~"^mtc")] do={ /ip route set $r disabled=yes '
             'comment=("mtc-wan-off " . [/ip route get $r comment]) }')
    # 3) tabulky a trasy
    order = [l["iface"] for l in active]
    strict: set[str] = set()
    for n in cfg["nets"]:
        if not n["fallback"]:
            strict.add(n["iface"])
    for s in cfg["servers"]:
        if s["on_down"] == "wait":
            strict.add(s["iface"])
    for f in cfg.get("services") or []:
        if not f["fallback"]:
            strict.add(f["iface"])
    for t in (vpn or {}).get("tunnels", []):
        strict.add(t["link"])
    for ifc in order:
        a.append(f'/routing table add name="mtc-{tag[ifc]}" fib comment="mtc-wan"')
    for ifc in sorted(strict, key=order.index):
        a.append(f'/routing table add name="mtc-{tag[ifc]}s" fib comment="mtc-wan"')
    for k, ifc in enumerate(order):
        t = tag[ifc]
        a.append(f'/ip route add dst-address=0.0.0.0/0 gateway={q(gw[ifc])} distance={k + 1} routing-table=main comment="mtc-wan {t} dflt"')
    for ifc in order:
        rest = [x for x in order if x != ifc]
        for d, x in enumerate([ifc] + rest):
            a.append(f'/ip route add dst-address=0.0.0.0/0 gateway={q(gw[x])} distance={d + 1} routing-table="mtc-{tag[ifc]}" '
                     f'comment="mtc-wan {tag[x]} dflt"')
    for ifc in sorted(strict, key=order.index):
        a.append(f'/ip route add dst-address=0.0.0.0/0 gateway={q(gw[ifc])} distance=1 routing-table="mtc-{tag[ifc]}s" '
                 f'comment="mtc-wan {tag[ifc]} dflt"')
    # 4) probes: the target only via its link (/32 + blackhole), Netwatch ICMP
    for l in active:
        t = tag[l["iface"]]
        for tg in l["targets"]:
            a.append(f'/ip route add dst-address={tg}/32 gateway={q(gw[l["iface"]])} distance=1 comment="mtc-wan {t} probe"')
            a.append(f'/ip route add dst-address={tg}/32 blackhole distance=250 comment="mtc-wan {t} hole"')
            a.append(f'/tool netwatch add host={tg} type=icmp interval=10s thr-loss-percent={cfg["probe"]["loss"]} '
                     f'comment="mtc-wan {t}"')
    # G: routes to the headquarters via the tunnels (order = cost), a probe to the far end of the tunnel, tunnel transport only via its link
    if vpn:
        for k, t in enumerate(vpn["tunnels"]):
            vt = f"vpn{k + 1}"
            for n in remote:
                a.append(f'/ip route add dst-address={n} gateway={q(t["iface"])} distance={k + 1} comment="mtc-wan {vt} dflt"')
            a.append(f'/tool netwatch add host={t["probe"]} type=icmp interval=10s thr-loss-percent={cfg["probe"]["loss"]} '
                     f'comment="mtc-wan {vt}"')
            a.append(f'/ip firewall mangle add chain=output protocol=udp src-port={t["port"]} action=mark-routing '
                     f'new-routing-mark="mtc-{tag[t["link"]]}s" passthrough=no comment="mtc-wan vpn {vt}"')
    a.append(f'/system script add name="mtc-wan" policy={routeros.SCRIPT_POLICY} comment="mtc-wan" '
             f'source={q_source(eval_script(tags, cfg["probe"]["back"]))}')
    a.append('/system scheduler add name="mtc-wan" interval=10s policy=' + routeros.SCRIPT_POLICY
             + ' comment="mtc-wan" on-event="/system script run mtc-wan"')
    # 5) connection marks: B (PCC), servers (outgoing ports only via the fixed link, replies via the same link)
    marks: list[str] = []
    inbound, services, saver = cfg.get("inbound") or [], cfg.get("services") or [], cfg.get("saver")
    need_mangle = sc == "B" or bool(cfg["servers"]) or bool(inbound) or bool(services)
    if need_mangle:
        for n in lan_dst:
            a.append(f'/ip firewall address-list add list="mtc-wan-lan" address={n} comment="mtc-wan"')
        for ifc in order:
            t = tag[ifc]
            a.append(f'/ip firewall mangle add chain=prerouting in-interface={q(ifc)} connection-state=new connection-mark=no-mark '
                     f'action=mark-connection new-connection-mark="mtc-{t}" passthrough=yes comment="mtc-wan vstup {t}"')
            marks.append(f"mtc-{t}")
        for s in cfg["servers"]:
            t = tag[s["iface"]] + ("s" if s["on_down"] == "wait" else "")
            for p in s["out_ports"]:
                a.append(f'/ip firewall mangle add chain=prerouting src-address={s["ip"]} protocol=tcp dst-port={p} '
                         f'dst-address-list=!mtc-wan-lan connection-state=new connection-mark=no-mark action=mark-connection '
                         f'new-connection-mark="mtc-{t}" passthrough=yes comment="mtc-wan server"')
            if f"mtc-{t}" not in marks:
                marks.append(f"mtc-{t}")
        # F: services by destination (the gateway resolves domains into an address list itself)
        for k, f in enumerate(services):
            lst = f"mtc-wan-f{k + 1}"
            for d in f["dst"]:
                a.append(f'/ip firewall address-list add list="{lst}" address={d} comment="mtc-wan"')
            t = tag[f["iface"]] + ("" if f["fallback"] else "s")
            a.append(f'/ip firewall mangle add chain=prerouting src-address-list=mtc-wan-lan dst-address-list="{lst}" '
                     f'connection-state=new connection-mark=no-mark action=mark-connection new-connection-mark="mtc-{t}" '
                     f'passthrough=yes comment="mtc-wan sluzba"')
            if f"mtc-{t}" not in marks:
                marks.append(f"mtc-{t}")
        if sc == "B":
            lb = [l for l in active if l["role"] == "lb"]
            for n in cfg["lb_nets"] or det["local"]:
                a.append(f'/ip firewall address-list add list="mtc-wan-lb" address={n} comment="mtc-wan"')
            total = sum(l["weight"] for l in lb)
            cls = "src-address" if cfg["split"] == "src" else "both-addresses-and-ports"
            slot = 0
            for l in lb:
                for _ in range(l["weight"]):
                    a.append(f'/ip firewall mangle add chain=prerouting src-address-list=mtc-wan-lb dst-address-list=!mtc-wan-lan '
                             f'connection-state=new connection-mark=no-mark per-connection-classifier={cls}:{total}/{slot} '
                             f'action=mark-connection new-connection-mark="mtc-{tag[l["iface"]]}" passthrough=yes '
                             f'comment="mtc-wan rozlozeni"')
                    slot += 1
        for m in marks:
            a.append(f'/ip firewall mangle add chain=prerouting src-address-list=mtc-wan-lan dst-address-list=!mtc-wan-lan '
                     f'dst-address-type=!local connection-mark="{m}" action=mark-routing new-routing-mark="{m}" passthrough=no comment="mtc-wan smer"')
            a.append(f'/ip firewall mangle add chain=output connection-mark="{m}" action=mark-routing new-routing-mark="{m}" '
                     f'passthrough=no comment="mtc-wan smer"')
        # FastTrack bypasses mangle: do not let marked connections through it
        a.append(':if ([:len [/ip firewall filter find where action=fasttrack-connection and disabled=no]] > 0) do={ '
                 '/ip firewall filter add chain=forward connection-state=established,related connection-mark=!no-mark '
                 'action=accept comment="mtc-wan bez fasttrack" '
                 'place-before=[:pick [/ip firewall filter find where action=fasttrack-connection and disabled=no] 0] }')
    # E: port forwarding to a server via the selected link (the reply goes via the same link thanks to the input mark)
    for fw in inbound:
        a.append(f'/ip firewall nat add chain=dstnat in-interface={q(fw["iface"])} protocol={fw["proto"]} '
                 f'dst-port={",".join(map(str, fw["ports"]))} action=dst-nat to-addresses={fw["to_ip"]} comment="mtc-wan prichozi"')
    # 6) C: networks by link (internal traffic stays in the main table; the D–F and server marks take precedence)
    if sc == "C" and cfg["nets"]:
        for n in lan_dst:
            a.append(f'/routing rule add dst-address={n} action=lookup-only-in-table table=main comment="mtc-wan vnitrni"')
        for m in marks if need_mangle else []:
            a.append(f'/routing rule add routing-mark="{m}" action=lookup-only-in-table table="{m}" comment="mtc-wan znacka"')
        for n in cfg["nets"]:
            t = tag[n["iface"]] + ("" if n["fallback"] else "s")
            a.append(f'/routing rule add src-address={n["net"]} action=lookup-only-in-table table="mtc-{t}" comment="mtc-wan sit"')
    # D: economical backup – only selected networks via the backup link (refuse new connections of the others), optionally a limit
    if saver:
        for n in saver["nets"]:
            a.append(f'/ip firewall address-list add list="mtc-wan-saver" address={n} comment="mtc-wan"')
        rule = (f'chain=forward out-interface={q(saver["iface"])} connection-state=new src-address-list=!mtc-wan-saver '
                f'action=reject reject-with=icmp-network-unreachable comment="mtc-wan usporna"')
        a.append(f':if ([:len [/ip firewall filter find where dynamic=no]] > 0) do={{ /ip firewall filter add {rule} '
                 f'place-before=[:pick [/ip firewall filter find where dynamic=no] 0] }} else={{ /ip firewall filter add {rule} }}')
        if saver["limit"]:
            lim = saver["limit"]
            a.append(f'/queue simple add name="mtc-wan-saver" target={q(saver["iface"])} max-limit={lim}M/{lim}M comment="mtc-wan"')
            # FastTrack bypasses queues: do not let backup link traffic through it
            for d in ("out", "in"):
                a.append(':if ([:len [/ip firewall filter find where action=fasttrack-connection and disabled=no]] > 0) do={ '
                         f'/ip firewall filter add chain=forward connection-state=established,related {d}-interface={q(saver["iface"])} '
                         'action=accept comment="mtc-wan bez fasttrack" '
                         'place-before=[:pick [/ip firewall filter find where action=fasttrack-connection and disabled=no] 0] }')
    # 7) masquerade on a link where it is missing
    for ifc in order:
        if not _masq_covered(inv, ifc):
            a.append(f'/ip firewall nat add chain=srcnat out-interface={q(ifc)} action=masquerade comment="mtc-wan"')
            changes.append({"field": f"{ifc} maškaráda", "before": None, "after": "přidána"})
    # 8) DNS
    if cfg["public_dns"]:
        a.append(f'/ip dns set servers={PUBLIC_DNS}')
        changes.append({"field": "DNS", "before": original.get("dns") or None, "after": PUBLIC_DNS})
    a.append(f':log warning "mtc-wan: scenar {sc} nasazen ({len(order)} linky)"')
    # --- revert: the original state of clients, manual routes and DNS; then clean up everything mtc-wan ---
    r: list[str] = []
    for ifc, v in original.get("dhcp", {}).items():
        r.append(f'/ip dhcp-client set [find where interface={q(ifc)}] add-default-route={"yes" if v != "no" else "no"} script=""')
    for ifc, v in original.get("pppoe", {}).items():
        r.append(f'/interface pppoe-client set [find where name={q(ifc)}] add-default-route={"yes" if v == "yes" else "no"}')
    r.append(':foreach r in=[/ip route find where comment~"^mtc-wan-off "] do={ :local c [/ip route get $r comment]; '
             '/ip route set $r disabled=no comment=[:pick $c 12 [:len $c]] }')
    if cfg["public_dns"]:
        r.append(f"/ip dns set servers={q(original.get('dns') or '')}")
    r.append(CLEANUP.rstrip())
    r.append(':log warning "mtc-wan: scenar odebran, puvodni nastaveni linek vraceno"')
    names = {"A": "hlavní + záloha", "B": "rozložení zátěže", "C": "sítě podle linek"}
    desc = " → ".join(f"{l['iface']}{' (' + l['name'] + ')' if l['name'] else ''}" for l in active)
    changes[:0] = [{"field": "scénář", "before": None, "after": f"{sc} · {names[sc]}"},
                   {"field": "linky", "before": None, "after": desc}]
    if sc == "B":
        changes.append({"field": "váhy", "before": None, "after": " : ".join(str(l["weight"]) for l in active if l["role"] == "lb")})
    for s in cfg["servers"]:
        changes.append({"field": f"server {s['name'] or s['ip']}", "before": None,
                        "after": f"pevná linka {s['iface']}" + (f", odchozí {','.join(map(str, s['out_ports']))}" if s["out_ports"] else "")})
    if saver:
        changes.append({"field": "úsporná záloha", "before": None,
                        "after": f"{saver['iface']}: jen {', '.join(saver['nets'])}" + (f", nejvýš {saver['limit']} Mb/s" if saver["limit"] else "")})
    for fw in inbound:
        changes.append({"field": f"příchozí {fw['name'] or fw['to_ip']}", "before": None,
                        "after": f"{fw['iface']} {fw['proto']} {','.join(map(str, fw['ports']))} → {fw['to_ip']}"})
        addr = str(dl[fw["iface"]].get("address") or "")
        try:
            ip = ipaddress.ip_interface(addr).ip if addr else None
        except ValueError:
            ip = None
        if ip is not None and not ip.is_global:
            warn.append(f"Linka {fw['iface']} má neveřejnou adresu {ip} (CGNAT nebo router poskytovatele) – přesměrování zvenku "
                        "bez nastavení u poskytovatele nepůjde.")
    if inbound:
        warn.append("Přesměrování pustí jen firewall, který propouští spojení přeložená v dstnat (výchozí konfigurace MikroTiku ano). "
                    "Přístup zevnitř přes veřejné jméno (hairpin NAT) zatím nenastavuje.")
    for f in services:
        changes.append({"field": f"služba {f['name']}", "before": None,
                        "after": f"{f['iface']}{'' if f['fallback'] else ' (bez zálohy)'}: {', '.join(f['dst'][:4])}{' …' if len(f['dst']) > 4 else ''}"})
    if any(not re.fullmatch(r"[0-9./]+", d) for f in services for d in f["dst"]):
        warn.append("Domény přeloží brána na adresy (seznam adres podle DNS). U služeb s mnoha adresami (CDN) to není úplně přesné.")
    if vpn:
        changes.append({"field": "VPN do centrály", "before": None,
                        "after": " → ".join(f"{t['iface']} ({t['link']})" for t in vpn["tunnels"]) + f": {', '.join(remote)}"})
        own = [str(r.get("dst-address")) for r in _rows(inv, "routes_static") if str(r.get("dst-address")) in remote
               and not str(r.get("comment") or "").startswith("mtc") and not _true(r.get("disabled"))]
        if own:
            warn.append(f"Na bráně jsou vlastní trasy do centrály ({', '.join(sorted(set(own)))}) – mají přednost nebo se pletou "
                        "s trasami scénáře; po ověření je vypni.")
        warn.append("VPN: druhou stranu (centrálu) controller nenastavuje – tunely tam musí odpovídat ručně. Tunel jde vždy jen svou linkou.")
    if need_mangle:
        warn.append("Označený provoz nejde přes FastTrack – víc práce pro procesor brány. Ověř výkon modelu.")
    if any(l["kind"] == "lte" for l in active):
        warn.append("LTE: brána trasy je rozhraní – ověř na testovací bráně, že LTE linka takhle funguje.")
    if det["blockers"]:
        raise ScenarioError("; ".join(det["blockers"]))
    script = "\n".join(a) + "\n"
    revert = "\n".join(r) + "\n"
    for s in (script, revert):
        s.encode("ascii")
    return {"apply": script, "revert": revert, "changes": changes, "warnings": warn, "original": original,
            "summary": f"Internet: scénář {sc} ({names[sc]}), linky {desc}"[:500]}


def basis(inv: dict) -> str:
    """Fingerprint of what the scenario was computed from (links, addresses, NAT) – a change between preview and use = a new plan."""
    keys = ("addresses", "dhcp_client", "pppoe_client", "routes_default", "fw_nat", "fw_mangle", "routing_rules", "wg")
    return hashlib.sha256(json.dumps({k: inv.get(k) for k in keys}, sort_keys=True, default=str).encode()).hexdigest()


# --- storing the scenario and change plans ---------------------------------------------------------------------------------

SECTIONS = ["interfaces", "addresses", "if_lists", "if_list_members", "routes_default", "routes_static",
            "routing_tables", "routing_rules", "fw_mangle", "fw_filter", "fw_nat", "dhcp_client", "dhcp_client_tables",
            "pppoe_client", "pppoe_client_tables", "netwatch", "dns", "wg"]


def _gateway(tx: Any, site_id: Any) -> dict:
    from .services import NotFound, ServiceError

    if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
        raise NotFound("lokalita neexistuje")
    gw = tx.fetchone(
        """SELECT id, coalesce(nullif(identity, ''), serial) AS name, ros_version, state, managed_at IS NOT NULL AS managed
           FROM device WHERE site_id = %(s)s AND role = 'gateway' AND state IN ('adopted', 'offline')
           ORDER BY created_at LIMIT 1""", {"s": str(site_id)})
    if not gw:
        raise ServiceError("lokalita nemá adoptovanou bránu")
    return gw


def _stored(tx: Any, site_id: Any) -> dict:
    r = tx.fetchone("SELECT data FROM site_policy WHERE site_id = %(s)s AND module = 'wan'", {"s": str(site_id)})
    return r["data"] if r else {}


def _store(tx: Any, tenant_id: Any, site_id: Any, data: dict, user_id: Any) -> None:
    from .services import _s

    tx.execute(
        """INSERT INTO site_policy (tenant_id, site_id, module, data, updated_by)
           VALUES (%(t)s, %(s)s, 'wan', %(d)s, %(u)s)
           ON CONFLICT (site_id, module) DO UPDATE
             SET data = EXCLUDED.data, updated_by = EXCLUDED.updated_by, updated_at = now()""",
        {"t": str(tenant_id), "s": str(site_id), "d": data, "u": _s(user_id)})


def deployed(inv: dict) -> bool:
    return any(str(r.get("comment") or "").startswith("mtc-wan ") for r in _rows(inv, "routes_static"))


def state(tx: Any, site_id: Any) -> dict:
    """For the form: gateway links and networks, the stored scenario, whether it is on the gateway, the state of the scenario's probes and links."""
    from . import inventory

    gw = _gateway(tx, site_id)
    inv = inventory.load(tx, gw["id"], SECTIONS)
    det = detect(inv, gw["ros_version"])
    st = _stored(tx, site_id)
    on = deployed(inv)
    links = {}
    for r in _rows(inv, "routes_static"):
        m = re.fullmatch(r"mtc-wan (wan\d+) dflt", str(r.get("comment") or ""))
        if m and str(r.get("routing-table") or "main") == "main":
            links[m.group(1)] = {"tag": m.group(1), "gateway": r.get("gateway"), "on": not _true(r.get("disabled")),
                                 "active": _true(r.get("active")), "probes": []}
    for n in _rows(inv, "netwatch"):
        m = re.fullmatch(r"mtc-wan (wan\d+)", str(n.get("comment") or ""))
        if m and m.group(1) in links:
            links[m.group(1)]["probes"].append({"host": n.get("host"), "status": n.get("status"), "loss": n.get("loss-percent"),
                                                "rtt": n.get("rtt-avg"), "since": n.get("since")})
    open_plan = tx.fetchone("""SELECT id, status, summary FROM config_plan WHERE device_id = %(d)s AND module = 'wan'
                               AND status IN ('draft', 'queued', 'confirming') ORDER BY id DESC LIMIT 1""", {"d": str(gw["id"])})
    return {"gateway": {"id": str(gw["id"]), "name": gw["name"], "version": gw["ros_version"], "managed": bool(gw["managed"])},
            "detect": det, "config": st.get("config"), "deployed": on,
            "links": sorted(links.values(), key=lambda x: int(x["tag"][3:])), "plan": open_plan,
            "defaults": DEFAULTS, "targets": TARGETS}


def _new_plan(tx: Any, tenant_id: Any, gw: dict, inv: dict, summary: str, changes: Any, script: str,
              revert: str | None, user_id: Any) -> int:
    from .plans import CONFIRM_MINUTES, require_managed
    from .services import _s

    require_managed(tx, gw["id"])  # a monitored gateway gets only the preview (the script to paste in WinBox)
    tx.execute("""UPDATE config_plan SET status = 'superseded' WHERE device_id = %(d)s
                  AND module = 'wan' AND status = 'draft'""", {"d": str(gw["id"])})
    row = tx.fetchone(
        """INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, revert_script,
                                    confirm_minutes, basis_sha, created_by)
           VALUES (%(t)s, %(d)s, 'wan', %(sum)s, %(chg)s, %(sc)s, %(rv)s, %(cm)s, %(b)s, %(u)s) RETURNING id""",
        {"t": str(tenant_id), "d": str(gw["id"]), "sum": summary[:500], "chg": changes, "sc": script, "rv": revert,
         "cm": CONFIRM_MINUTES, "b": basis(inv), "u": _s(user_id)})
    return row["id"]


def plan(db: Any, tenant_id: Any, site_id: Any, cfg: Any, user_id: Any = None, ip: str | None = None,
         preview: bool = False) -> dict:
    """Preview or deployment plan of the scenario with automatic revert. Stores the scenario configuration."""
    from . import inventory
    from .db import tenant_scope
    from .services import ServiceError, audit

    with tenant_scope(db, tenant_id) as tx:
        gw = _gateway(tx, site_id)
        inv = inventory.load(tx, gw["id"], SECTIONS)
        try:
            c = normalize(cfg, detect(inv, gw["ros_version"]))
            st = _stored(tx, site_id)
            orig = st.get("original") if deployed(inv) else None
            g = generate(c, inv, orig, gw["ros_version"])
        except ScenarioError as e:
            raise ServiceError(str(e)) from e
        out = {"config": c, "changes": g["changes"], "warnings": g["warnings"], "script": g["apply"],
               "revert": g["revert"], "summary": g["summary"]}
        if preview:
            return out
        from .plans import require_managed

        require_managed(tx, gw["id"])  # before storing the scenario
        _store(tx, tenant_id, site_id, dict(st, config=c, original=g["original"]), user_id)
        pid = _new_plan(tx, tenant_id, gw, inv, g["summary"], {"wan": c["scenario"], "items": g["changes"]},
                        g["apply"], g["revert"], user_id)
        audit(tx, "plan.create", tenant_id=tenant_id, user_id=user_id, target=f"device:{gw['id']}",
              after={"plan_id": pid, "module": "wan", "scenario": c["scenario"],
                     "links": [l["iface"] for l in c["links"] if l["role"] != "off"]}, ip=ip)
    return dict(out, plan_id=pid)


def remove_plan(db: Any, tenant_id: Any, site_id: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Plan to remove the scenario: restores the original link settings. The revert (when the gateway does not respond) deploys the scenario again."""
    from . import inventory
    from .db import tenant_scope
    from .services import ServiceError, audit

    with tenant_scope(db, tenant_id) as tx:
        gw = _gateway(tx, site_id)
        inv = inventory.load(tx, gw["id"], SECTIONS)
        if not deployed(inv):
            raise ServiceError("scénář na bráně není")
        st = _stored(tx, site_id)
        if not st.get("config"):
            raise ServiceError("uložený scénář chybí – odeber ho ručně (vše má komentář mtc-wan)")
        try:
            g = generate(normalize(st["config"], detect(inv, gw["ros_version"])), inv, st.get("original"), gw["ros_version"])
        except ScenarioError as e:
            raise ServiceError(str(e)) from e
        pid = _new_plan(tx, tenant_id, gw, inv, "Internet: odebrat scénář linek, vrátit původní nastavení",
                        {"wan": "remove"}, g["revert"], g["apply"], user_id)
        audit(tx, "plan.create", tenant_id=tenant_id, user_id=user_id, target=f"device:{gw['id']}",
              after={"plan_id": pid, "module": "wan", "scenario": "remove"}, ip=ip)
    return {"plan_id": pid, "script": g["revert"]}


def test_plan(db: Any, tenant_id: Any, site_id: Any, tag: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Failover test: the gateway disables the link as in an outage; the probes keep measuring, the script enables it by itself after the return time."""
    from . import inventory
    from .db import tenant_scope
    from .services import ServiceError, audit

    if not isinstance(tag, str) or not re.fullmatch(r"wan\d{1,2}", tag):
        raise ServiceError("neplatná linka")
    with tenant_scope(db, tenant_id) as tx:
        gw = _gateway(tx, site_id)
        inv = inventory.load(tx, gw["id"], SECTIONS)
        if not any(str(r.get("comment") or "") == f"mtc-wan {tag} dflt" for r in _rows(inv, "routes_static")):
            raise ServiceError("linka ve scénáři na bráně není")
        on = [r for r in _rows(inv, "routes_static") if str(r.get("comment") or "") == f"mtc-wan {tag} dflt"
              and str(r.get("routing-table") or "main") == "main" and not _true(r.get("disabled"))]
        if not on:
            raise ServiceError("linka je teď vypnutá – počkej, až se vrátí")
        script = (f':log warning "mtc-wan: {tag} zkouska prepnuti (z controlleru)"\n'
                  f'/ip route disable [find where comment="mtc-wan {tag} dflt"]\n'
                  f'/ip firewall connection remove [find where connection-mark="mtc-{tag}"]\n')
        pid = _new_plan(tx, tenant_id, gw, inv, f"Internet: zkouška přepnutí – vypnout {tag}, návrat sám po sondách",
                        {"wan": "test", "tag": tag}, script, None, user_id)
        audit(tx, "plan.create", tenant_id=tenant_id, user_id=user_id, target=f"device:{gw['id']}",
              after={"plan_id": pid, "module": "wan", "test": tag}, ip=ip)
    return {"plan_id": pid}
