"""Více linek k internetu podle scénáře (makety 41–43): A hlavní + záloha, B rozložení zátěže, C sítě podle linek,
k tomu servery s pevnou linkou.

Controller ze scénáře vygeneruje konfiguraci brány; rozhoduje pak brána sama (přepnutí funguje i bez controlleru):
- každá linka má vlastní routovací tabulku `mtc-wanN` s výchozí trasou přes linku a pod ní ostatní linky jako záloha;
  v hlavní tabulce jsou linky podle pořadí (vzdálenost),
- hlídání internetu: Netwatch (ICMP) na cíle vyhrazené pro linku; cíl má trasu /32 přes svou linku a pod ní
  blackhole – sonda tak nikdy neměří jinou linkou (funguje i u PPPoE a DHCP bez pevné brány),
- skript `mtc-wan` (plánovač každých 10 s) linku, jejíž všechny sondy jsou dole, vypne (trasy `mtc-wan wanN dflt`),
  zruší spojení přeložená na její adresu a zapíše `mtc-wan: wanN down`; zpět ji zapne, až sondy vydrží odpovídat
  nastavenou dobu (`mtc-wan: wanN up`). Stav je v konfiguraci (vypnuté trasy), přežije restart,
- B: značky spojení PCC (podle adresy klienta nebo spojení) s vahami, C: routovací pravidla podle zdrojové sítě,
  servery: značka podle vstupní linky (odpovědi stejnou linkou) a odchozí porty jen pevnou linkou.
Vše, co controller vytvoří, má komentář začínající `mtc-wan`; DHCP/PPPoE klienti linek přestanou přidávat
vlastní výchozí trasu, ruční výchozí trasy v hlavní tabulce se vypnou s komentářem `mtc-wan-off …` – návrat vše
vrátí. Nic z toho se zatím neověřovalo na skutečné bráně s více linkami.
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
# veřejné cíle sond po linkách (sekundární adresy veřejných DNS – klienti je obvykle nepoužívají jako DNS;
# trasa /32 přes linku platí pro všechen provoz k cíli)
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


MIN_VERSION = (7, 12)     # :timestamp ve skriptu, thr-loss-percent u ICMP sondy Netwatch


def detect(inv: dict, version: str | None = None) -> dict:
    """Linky brány a vnitřní sítě (pro výběr ve formuláři a kontrolu scénáře)."""
    a = analyze(inv) or {"wans": []}
    links = [{"iface": w["name"], "kind": w["kind"], "address": w["address"], "gateway": w["gateway"], "up": w["up"]}
             for w in a.get("wans", []) if w["kind"] != "tunnel"]
    have = {l["iface"] for l in links}
    # linky, které teď nemají aktivní výchozí trasu (scénář je vypnul při výpadku, klient bez vlastní trasy)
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
    bl = blockers(inv, a)
    m = re.match(r"(\d+)\.(\d+)", str(version or ""))
    if m and (int(m.group(1)), int(m.group(2))) < MIN_VERSION:
        bl.insert(0, f"RouterOS {version} je starší než {MIN_VERSION[0]}.{MIN_VERSION[1]} – nejdřív aktualizuj bránu")
    return {"links": links, "local": local, "blockers": bl}


def blockers(inv: dict, a: dict | None = None) -> list[str]:
    """Vlastní nastavení více linek na bráně, které by scénář rozbil – controller ho nepřepisuje."""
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
    """Zkontroluje a doplní konfiguraci scénáře podle linek a sítí brány. ScenarioError = chyba pro uživatele."""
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
    return {"scenario": sc, "links": links, "probe": probe, "split": split, "lb_nets": lb_nets, "nets": nets,
            "servers": servers, "public_dns": bool(cfg.get("public_dns"))}


# --- generování konfigurace ------------------------------------------------------------------------------------

def _gw(link: dict, det_link: dict) -> str:
    """Brána trasy: rozhraní (PPPoE, LTE) nebo adresa poskytovatele vázaná na rozhraní (DHCP, pevná adresa)."""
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
"""


def eval_script(tags: list[tuple[str, str]], back: int) -> str:
    """Skript `mtc-wan`: linka dole = všechny její sondy dole; návrat až po `back` s odpovídání."""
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


def generate(cfg: dict, inv: dict, original: dict | None = None, version: str | None = None) -> dict:
    """{apply, revert, summary, changes, warnings, original}. cfg už prošlo normalize()."""
    det = detect(inv, version)
    dl = {l["iface"]: l for l in det["links"]}
    sc = cfg["scenario"]
    active = [l for l in cfg["links"] if l["role"] != "off"]
    if sc == "B":     # pořadí: linky v rozložení, pak záloha
        active = [l for l in active if l["role"] == "lb"] + [l for l in active if l["role"] == "backup"]
    tags = [(f"wan{i + 1}", l["iface"]) for i, l in enumerate(active)]
    tag = {l["iface"]: f"wan{i + 1}" for i, l in enumerate(active)}
    gw = {l["iface"]: _gw(l, dl[l["iface"]]) for l in active}
    # původní stav klientů a DNS (zachytí se při prvním nasazení, kdy na bráně ještě nic mtc-wan není)
    if original is None:
        original = {"dhcp": {str(c.get("interface")): str(c.get("add-default-route") or "yes") for c in _rows(inv, "dhcp_client")
                             if str(c.get("interface")) in tag and not c.get("mtc_script")},
                    "pppoe": {str(c.get("name")): str(c.get("add-default-route") or "no") for c in _rows(inv, "pppoe_client")
                              if str(c.get("name")) in tag},
                    "dns": str(((inv.get("dns") or [{}])[0] if isinstance(inv.get("dns"), list) else inv.get("dns") or {}).get("servers") or "")}
    a: list[str] = [CLEANUP.rstrip()]
    changes: list[dict] = []
    warn: list[str] = []
    # 1) klienti linek bez vlastní výchozí trasy (trasy spravuje scénář), DHCP mění bránu tras skriptem
    for l in active:
        t = tag[l["iface"]]
        if l["kind"] == "dhcp":
            src = (f':if ($bound = 1) do={{ /ip route set [find where comment~"^mtc-wan {t} (dflt|probe)\\$"] '
                   f'gateway=($"gateway-address" . "%" . $interface) }}')
            a.append(f"/ip dhcp-client set [find where interface={q(l['iface'])}] add-default-route=no script={q_source(src)}")
        elif l["kind"] == "pppoe":
            a.append(f"/interface pppoe-client set [find where name={q(l['iface'])}] add-default-route=no")
    # 2) ruční výchozí trasy v hlavní tabulce vypnout a označit (návrat je zapne)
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
    # 4) sondy: cíl jen přes svou linku (/32 + blackhole), Netwatch ICMP
    for l in active:
        t = tag[l["iface"]]
        for tg in l["targets"]:
            a.append(f'/ip route add dst-address={tg}/32 gateway={q(gw[l["iface"]])} distance=1 comment="mtc-wan {t} probe"')
            a.append(f'/ip route add dst-address={tg}/32 blackhole distance=250 comment="mtc-wan {t} hole"')
            a.append(f'/tool netwatch add host={tg} type=icmp interval=10s thr-loss-percent={cfg["probe"]["loss"]} '
                     f'comment="mtc-wan {t}"')
    a.append(f'/system script add name="mtc-wan" policy={routeros.SCRIPT_POLICY} comment="mtc-wan" '
             f'source={q_source(eval_script(tags, cfg["probe"]["back"]))}')
    a.append('/system scheduler add name="mtc-wan" interval=10s policy=' + routeros.SCRIPT_POLICY
             + ' comment="mtc-wan" on-event="/system script run mtc-wan"')
    # 5) značky spojení: B (PCC), servery (odchozí porty jen pevnou linkou, odpovědi stejnou linkou)
    marks: list[str] = []
    need_mangle = sc == "B" or bool(cfg["servers"])
    if need_mangle:
        for n in det["local"]:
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
        # FastTrack obchází mangle: označená spojení přes něj nepustit
        a.append(':if ([:len [/ip firewall filter find where action=fasttrack-connection and disabled=no]] > 0) do={ '
                 '/ip firewall filter add chain=forward connection-state=established,related connection-mark=!no-mark '
                 'action=accept comment="mtc-wan bez fasttrack" '
                 'place-before=[:pick [/ip firewall filter find where action=fasttrack-connection and disabled=no] 0] }')
    # 6) C: sítě podle linek (vnitřní provoz zůstává v hlavní tabulce)
    if sc == "C" and cfg["nets"]:
        for n in det["local"]:
            a.append(f'/routing rule add dst-address={n} action=lookup-only-in-table table=main comment="mtc-wan vnitrni"')
        for n in cfg["nets"]:
            t = tag[n["iface"]] + ("" if n["fallback"] else "s")
            a.append(f'/routing rule add src-address={n["net"]} action=lookup-only-in-table table="mtc-{t}" comment="mtc-wan sit"')
    # 7) maškaráda na lince, kde chybí
    for ifc in order:
        if not _masq_covered(inv, ifc):
            a.append(f'/ip firewall nat add chain=srcnat out-interface={q(ifc)} action=masquerade comment="mtc-wan"')
            changes.append({"field": f"{ifc} maškaráda", "before": None, "after": "přidána"})
    # 8) DNS
    if cfg["public_dns"]:
        a.append(f'/ip dns set servers={PUBLIC_DNS}')
        changes.append({"field": "DNS", "before": original.get("dns") or None, "after": PUBLIC_DNS})
    a.append(f':log warning "mtc-wan: scenar {sc} nasazen ({len(order)} linky)"')
    # --- návrat: původní stav klientů, ruční trasy a DNS; pak úklid všeho mtc-wan ---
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
    """Otisk toho, z čeho se scénář počítal (linky, adresy, NAT) – změna mezi náhledem a použitím = nový plán."""
    keys = ("addresses", "dhcp_client", "pppoe_client", "routes_default", "fw_nat", "fw_mangle", "routing_rules")
    return hashlib.sha256(json.dumps({k: inv.get(k) for k in keys}, sort_keys=True, default=str).encode()).hexdigest()


# --- uložení scénáře a plány změn ---------------------------------------------------------------------------------

SECTIONS = ["interfaces", "addresses", "if_lists", "if_list_members", "routes_default", "routes_static",
            "routing_tables", "routing_rules", "fw_mangle", "fw_filter", "fw_nat", "dhcp_client", "dhcp_client_tables",
            "pppoe_client", "pppoe_client_tables", "netwatch", "dns"]


def _gateway(tx: Any, site_id: Any) -> dict:
    from .services import NotFound, ServiceError

    if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
        raise NotFound("lokalita neexistuje")
    gw = tx.fetchone(
        """SELECT id, coalesce(nullif(identity, ''), serial) AS name, ros_version, state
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
    """Pro formulář: linky a sítě brány, uložený scénář, jestli je na bráně, stav sond a linek scénáře."""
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
    return {"gateway": {"id": str(gw["id"]), "name": gw["name"], "version": gw["ros_version"]},
            "detect": det, "config": st.get("config"), "deployed": on,
            "links": sorted(links.values(), key=lambda x: int(x["tag"][3:])), "plan": open_plan,
            "defaults": DEFAULTS, "targets": TARGETS}


def _new_plan(tx: Any, tenant_id: Any, gw: dict, inv: dict, summary: str, changes: Any, script: str,
              revert: str | None, user_id: Any) -> int:
    from .plans import CONFIRM_MINUTES
    from .services import _s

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
    """Náhled (preview) nebo plán nasazení scénáře s automatickým návratem. Uloží konfiguraci scénáře."""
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
        _store(tx, tenant_id, site_id, dict(st, config=c, original=g["original"]), user_id)
        pid = _new_plan(tx, tenant_id, gw, inv, g["summary"], {"wan": c["scenario"], "items": g["changes"]},
                        g["apply"], g["revert"], user_id)
        audit(tx, "plan.create", tenant_id=tenant_id, user_id=user_id, target=f"device:{gw['id']}",
              after={"plan_id": pid, "module": "wan", "scenario": c["scenario"],
                     "links": [l["iface"] for l in c["links"] if l["role"] != "off"]}, ip=ip)
    return dict(out, plan_id=pid)


def remove_plan(db: Any, tenant_id: Any, site_id: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Plán odebrání scénáře: vrátí původní nastavení linek. Návrat (když se brána neozve) scénář nasadí znovu."""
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
    """Zkouška přepnutí: brána linku vypne jako při výpadku; sondy dál měří, skript ji po době návratu zapne sám."""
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
