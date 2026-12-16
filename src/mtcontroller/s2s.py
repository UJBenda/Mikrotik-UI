"""WireGuard between sites (mockup 48) – a link between two managed gateways, primary and backup path.

- Link = one or two paths; path = tunnel `s2s-<slug>-a|b` on both gateways, each over its own uplink.
  The tunnel network is a /30 (side A .1, side B .2), allocated by the controller from 10.255.0.0/16.
- Keys are created on the gateways when the interface is created and never leave the gateway. The controller reads
  only the peer's public key from the inventory – the peer is added at the next reconcile, once both gateways have
  reported the interface.
- Peer address per path: DDNS (IP Cloud – the controller reads the name from the inventory), DNS name, IP address,
  or none (a side behind CGNAT only calls out and keeps the NAT hole open with keepalive). The gateway script
  `mtc-s2s-watch` resolves the name every 30 s and rewrites the endpoint by itself on change, without the controller;
  when the path has an uplink selected (multi-WAN scenario, table `mtc-wanNs`) it also keeps a /32 routing rule.
- Routes to the peer's networks over each path (distance 1 / 2) + blackhole 254 – when no path works, internal
  traffic does not leak to the internet. Monitoring: fast (script `mtc-s2s` pings the peer inside the tunnel,
  disables the path routes after N losses, restores after it settles) or standard (check-gateway=ping).
- Address lists `s2s-<slug>` (peer networks), `s2s-local-<slug>` (own), `s2s-all` (all peers);
  NAT exemption before masquerade, MSS clamp, input to the tunnel port, firewall zone `S2S-<SLUG>`.
  Everything a link creates on the gateway has the comment `mtc-s2s` (firewall rules `mtc-fw: s2s …`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

from .db import Database, Tx, tenant_scope
from .routeros import SCRIPT_POLICY, q, q_source
from .services import NotFound, ServiceError, _s, audit

NAME_RE = re.compile(r"^[^\x00-\x1f\"\\$?]{1,40}$")
SLUG_RE = re.compile(r"^[a-z][a-z0-9]{0,9}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
MODES = ("ddns", "name", "ip", "none")
COMMENT = "mtc-s2s"
FW_PREFIX = "mtc-fw: "
TUN_BLOCK = ipaddress.IPv4Network("10.255.0.0/16")
WATCH = "mtc-s2s-watch"
FAIL = "mtc-s2s"
ALL_LIST = "s2s-all"
MAX_LINKS = 32
DEFAULT_PORT = 51830
DEFAULTS = {"mtu": 1420, "keepalive": 25, "monitor": "fast", "probe_s": 1, "loss": 3, "back_s": 10, "port": DEFAULT_PORT}


def iface(slug: str, idx: int) -> str:
    return f"s2s-{slug}-{'ab'[idx]}"


def zone(slug: str) -> str:
    return f"S2S-{slug.upper()}"


def remote_list(slug: str) -> str:
    return f"s2s-{slug}"


def local_list(slug: str) -> str:
    return f"s2s-local-{slug}"


def _gateway(tx: Tx, site_id: Any) -> dict | None:
    """Managed gateway of the site, or None (a link is possible only between gateways whose firewall the controller manages)."""
    from .takeover import _zone_gateway

    _gw, d, why = _zone_gateway(tx, site_id)
    return None if why else d


def _int(v: Any, lo: int, hi: int, what: str, default: int) -> int:
    if v is None or v == "":
        return default
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ServiceError(f"{what}: číslo {lo}–{hi}") from None
    if not lo <= n <= hi:
        raise ServiceError(f"{what}: číslo {lo}–{hi}")
    return n


def _side(v: Any, idx: int, what: str, wans: set[str]) -> dict:
    from .vpn import RESERVED_PORTS

    if not isinstance(v, dict):
        raise ServiceError(f"{what}: chybí nastavení strany")
    mode = v.get("mode") or "ddns"
    if mode not in MODES:
        raise ServiceError(f"{what}: adresa je DDNS, jméno DNS, IP adresa, nebo žádná (za CGNAT)")
    host = str(v.get("host") or "").strip().lower()
    if mode == "name":
        if not HOST_RE.fullmatch(host):
            raise ServiceError(f"{what}: jméno DNS, třeba gw-brno.firma.cz")
    elif mode == "ip":
        try:
            host = str(ipaddress.IPv4Address(host))
        except ValueError:
            raise ServiceError(f"{what}: IPv4 adresa linky") from None
    else:
        host = ""
    wan = v.get("wan") or None
    if wan is not None and str(wan) not in wans:
        raise ServiceError(f"{what}: linka {wan} není ve scénáři linek brány (Nastavení → Internet)")
    port = _int(v.get("port"), 1024, 65535, f"{what}: port", DEFAULT_PORT + idx)
    if port in RESERVED_PORTS:
        raise ServiceError(f"{what}: port {port} používá brána pro jiné služby")
    return {"wan": str(wan) if wan else None, "mode": mode, "host": host, "port": port}


def _site_nets(tx: Tx, site_id: Any) -> list[ipaddress.IPv4Network]:
    from .vpn import _site_nets as nets

    return nets(tx, site_id)


def _used_nets(tx: Tx, link_id: Any) -> list[ipaddress.IPv4Network]:
    """Networks the tunnel network must not overlap: other links, site networks, VPN pools."""
    out: list[ipaddress.IPv4Network] = []
    for r in tx.fetchall("SELECT paths FROM s2s_link WHERE id IS DISTINCT FROM %(i)s", {"i": _s(link_id)}):
        for p in r["paths"] or []:
            try:
                out.append(ipaddress.IPv4Network(str(p.get("net"))))
            except (ValueError, AttributeError):
                continue
    for r in tx.fetchall("SELECT id FROM site"):
        out += _site_nets(tx, r["id"])
    for r in tx.fetchall("SELECT pool::text AS pool FROM vpn_server"):
        out.append(ipaddress.IPv4Network(r["pool"]))
    return out


def _free_net(used: list[ipaddress.IPv4Network]) -> str:
    for n in TUN_BLOCK.subnets(new_prefix=30):
        if not any(n.overlaps(u) for u in used):
            used.append(n)
            return str(n)
    raise ServiceError("v 10.255.0.0/16 není volná síť /30 pro tunel")


def _ports_in_use(tx: Tx, site_id: Any, link_id: Any) -> dict[int, str]:
    """Ports already listening on the site gateway (VPN servers, other links)."""
    out = {int(r["port"]): f"VPN server {r['name']}" for r in
           tx.fetchall("SELECT name, port FROM vpn_server WHERE site_id = %(s)s", {"s": str(site_id)})}
    for r in tx.fetchall("""SELECT name, site_a, paths FROM s2s_link WHERE (site_a = %(s)s OR site_b = %(s)s)
                            AND id IS DISTINCT FROM %(i)s""", {"s": str(site_id), "i": _s(link_id)}):
        me = "a" if str(r["site_a"]) == str(site_id) else "b"
        for p in r["paths"] or []:
            try:
                out[int(p[me]["port"])] = f"spoj {r['name']}"
            except (KeyError, TypeError, ValueError):
                continue
    return out


def validate(tx: Tx, data: Any, link_id: Any = None, old: dict | None = None) -> dict:
    from .wanscen import link_tables

    if not isinstance(data, dict):
        raise ServiceError("spoj musí být objekt")
    name = str(data.get("name") or "").strip()
    if not NAME_RE.fullmatch(name):
        raise ServiceError("název spoje: 1–40 znaků bez uvozovek")
    if old is not None:
        slug, site_a, site_b = old["slug"], str(old["site_a"]), str(old["site_b"])
    else:
        from .vpn import slugify

        slug = str(data.get("slug") or "").strip().lower() or slugify(name, 10).replace("-", "")
        if not SLUG_RE.fullmatch(slug):
            raise ServiceError("zkratka spoje: malá písmena a číslice, začíná písmenem, nejvýš 10 (rozhraní s2s-…)")
        site_a, site_b = str(data.get("site_a") or ""), str(data.get("site_b") or "")
        if site_a == site_b:
            raise ServiceError("spoj musí vést mezi dvěma různými lokalitami")
    names = {}
    for s in (site_a, site_b):
        try:
            r = tx.fetchone("SELECT name FROM site WHERE id = %(s)s", {"s": s})
        except Exception:      # noqa: BLE001 – invalid uuid
            r = None
        if not r:
            raise ServiceError("lokalita spoje neexistuje")
        if _gateway(tx, s) is None:
            raise ServiceError(f"lokalita {r['name']}: spoj jde jen mezi branami, které controller řídí (převzatá brána)")
        names[s] = r["name"]
    rows = data.get("paths")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 2:
        raise ServiceError("spoj má jednu (hlavní) nebo dvě (hlavní a záložní) cesty")
    wans = {site_a: set(link_tables(tx, site_a)), site_b: set(link_tables(tx, site_b))}
    busy = {site_a: _ports_in_use(tx, site_a, link_id), site_b: _ports_in_use(tx, site_b, link_id)}
    used = _used_nets(tx, link_id)
    old_nets = [p.get("net") for p in (old or {}).get("paths") or []]
    paths = []
    for i, r in enumerate(rows):
        label = "hlavní cesta" if i == 0 else "záložní cesta"
        if not isinstance(r, dict):
            raise ServiceError(f"{label}: chybí nastavení")
        a = _side(r.get("a"), i, f"{label}, {names[site_a]}", wans[site_a])
        b = _side(r.get("b"), i, f"{label}, {names[site_b]}", wans[site_b])
        if a["mode"] == "none" and b["mode"] == "none":
            raise ServiceError(f"{label}: aspoň jedna strana musí mít adresu (DDNS, jméno nebo IP) – obě za CGNAT se nespojí")
        for s, x in ((site_a, a), (site_b, b)):
            if x["port"] in busy[s]:
                raise ServiceError(f"{label}, {names[s]}: port {x['port']} už používá {busy[s][x['port']]}")
            busy[s][x["port"]] = label
        net = old_nets[i] if i < len(old_nets) and old_nets[i] else _free_net(used)
        paths.append({"net": net, "a": a, "b": b})
    if len(paths) == 2 and paths[0]["a"]["wan"] == paths[1]["a"]["wan"] and paths[0]["b"]["wan"] == paths[1]["b"]["wan"] \
            and (paths[0]["a"]["host"], paths[0]["b"]["host"]) == (paths[1]["a"]["host"], paths[1]["b"]["host"]):
        raise ServiceError("záložní cesta musí vést jinou linkou nebo na jinou adresu aspoň na jedné straně")
    for na in _site_nets(tx, site_a):
        for nb in _site_nets(tx, site_b):
            if na.overlaps(nb):
                raise ServiceError(f"sítě lokalit se překrývají ({na} a {nb}) – trasy přes spoj by nefungovaly")
    if old is None:
        if tx.fetchone("SELECT 1 FROM s2s_link WHERE slug = %(s)s", {"s": slug}):
            raise ServiceError(f"zkratku {slug} už má jiný spoj")
        if int(tx.fetchone("SELECT count(*) AS n FROM s2s_link")["n"]) >= MAX_LINKS:
            raise ServiceError(f"nejvýš {MAX_LINKS} spojů")
    monitor = data.get("monitor") or DEFAULTS["monitor"]
    if monitor not in ("fast", "standard"):
        raise ServiceError("hlídání: rychlé nebo standardní")
    return {"name": name, "slug": slug, "site_a": site_a, "site_b": site_b, "paths": paths,
            "mtu": _int(data.get("mtu"), 1280, 1500, "MTU", DEFAULTS["mtu"]),
            "keepalive": _int(data.get("keepalive"), 0, 120, "udržovat spojení (s)", DEFAULTS["keepalive"]),
            "monitor": monitor,
            "probe_s": _int(data.get("probe_s"), 1, 10, "ping každých (s)", DEFAULTS["probe_s"]),
            "loss": _int(data.get("loss"), 1, 10, "výpadek po ztrátách", DEFAULTS["loss"]),
            "back_s": _int(data.get("back_s"), 0, 600, "návrat po (s)", DEFAULTS["back_s"]),
            "enabled": data.get("enabled", True) is not False}


def _devices(tx: Tx, v: dict) -> list[str]:
    return [str(d["id"]) for d in (_gateway(tx, v["site_a"]), _gateway(tx, v["site_b"])) if d]


def _of_site(tx: Tx, link_id: Any, site_id: Any) -> dict:
    old = tx.fetchone("SELECT * FROM s2s_link WHERE id = %(i)s AND (site_a = %(s)s OR site_b = %(s)s)",
                      {"i": str(link_id), "s": str(site_id)})
    if not old:
        raise NotFound("spoj neexistuje")
    return old


def save(db: Database, tenant_id: Any, site_id: Any, data: Any, link_id: Any = None, user_id: Any = None,
         ip: str | None = None) -> dict:
    """New (side A = this site) or edited link. Deployment to both gateways (reconcile) is started by the caller."""
    with tenant_scope(db, tenant_id) as tx:
        old = None
        if link_id is not None:
            old = _of_site(tx, link_id, site_id)
        elif isinstance(data, dict):
            data = {**data, "site_a": str(site_id)}
        v = validate(tx, data, link_id, old)
        keys = ("name", "paths", "mtu", "keepalive", "monitor", "probe_s", "loss", "back_s", "enabled")
        if old is not None:
            tx.execute("""UPDATE s2s_link SET name = %(name)s, paths = %(paths)s, mtu = %(mtu)s, keepalive = %(keepalive)s,
                              monitor = %(monitor)s, probe_s = %(probe_s)s, loss = %(loss)s, back_s = %(back_s)s,
                              enabled = %(enabled)s, updated_at = now() WHERE id = %(i)s""", {**v, "i": str(link_id)})
            lid = str(link_id)
        else:
            lid = str(tx.fetchone(
                """INSERT INTO s2s_link (tenant_id, name, slug, site_a, site_b, paths, mtu, keepalive, monitor, probe_s,
                                         loss, back_s, enabled, created_by)
                   VALUES (%(t)s, %(name)s, %(slug)s, %(site_a)s, %(site_b)s, %(paths)s, %(mtu)s, %(keepalive)s,
                           %(monitor)s, %(probe_s)s, %(loss)s, %(back_s)s, %(enabled)s, %(u)s) RETURNING id""",
                {**v, "t": str(tenant_id), "u": _s(user_id)})["id"])
        audit(tx, "s2s.save", tenant_id=tenant_id, user_id=user_id, target=f"s2s:{lid}",
              before={k: old[k] for k in keys} if old else None, after={**{k: v[k] for k in keys}, "slug": v["slug"],
                                                                         "site_a": v["site_a"], "site_b": v["site_b"]}, ip=ip)
        return {"id": lid, "slug": v["slug"], "sites": [v["site_a"], v["site_b"]], "devices": _devices(tx, v),
                "paths": v["paths"]}


def delete(db: Database, tenant_id: Any, site_id: Any, link_id: Any, user_id: Any = None, ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        old = _of_site(tx, link_id, site_id)
        tx.execute("DELETE FROM s2s_link WHERE id = %(i)s", {"i": str(link_id)})
        audit(tx, "s2s.delete", tenant_id=tenant_id, user_id=user_id, target=f"s2s:{link_id}",
              before={"name": old["name"], "slug": old["slug"], "site_a": str(old["site_a"]), "site_b": str(old["site_b"])}, ip=ip)
        v = {"site_a": str(old["site_a"]), "site_b": str(old["site_b"])}
        return {"sites": [v["site_a"], v["site_b"]], "devices": _devices(tx, v)}


# --- model for the gateway (gwcfg) ------------------------------------------------------------------------

def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _cloud_name(inv: dict) -> str:
    from .gwcfg import cloud_of, cloud_on

    c = cloud_of(inv)
    name = str((c or {}).get("dns-name") or "").strip().lower()
    return name if cloud_on(c) and HOST_RE.fullmatch(name) else ""


def _tun(net: str, side: str) -> tuple[str, str]:
    """(this side's address with mask, peer address) in the /30 tunnel network."""
    n = ipaddress.IPv4Network(net)
    a, b = n.network_address + 1, n.network_address + 2
    mine, other = (a, b) if side == "a" else (b, a)
    return f"{mine}/{n.prefixlen}", str(other)


def model(tx: Tx, site_id: Any) -> list[dict]:
    """Site links in the shape for the gateway reconcile: one item = this side of one link."""
    from . import inventory
    from .wanscen import link_tables

    out = []
    rows = tx.fetchall("""SELECT * FROM s2s_link WHERE enabled AND (site_a = %(s)s OR site_b = %(s)s) ORDER BY slug""",
                       {"s": str(site_id)})
    if not rows:
        return out
    tables = link_tables(tx, site_id)
    local = [str(n) for n in _site_nets(tx, site_id)]
    for r in rows:
        me = "a" if str(r["site_a"]) == str(site_id) else "b"
        other = "b" if me == "a" else "a"
        osite = r["site_b"] if me == "a" else r["site_a"]
        ogw = _gateway(tx, osite)
        oinv = inventory.load(tx, ogw["id"], ["wg", "cloud"]) if ogw else {}
        okeys = {str(w.get("name")): str(w.get("public-key") or "") for w in _rows(oinv, "wg")}
        remote = [str(n) for n in _site_nets(tx, osite)]
        oname = tx.fetchone("SELECT name FROM site WHERE id = %(s)s", {"s": str(osite)})["name"]
        paths = []
        for i, p in enumerate(r["paths"] or []):
            mine, theirs = p[me], p[other]
            addr, peer_ip = _tun(p["net"], me)
            host = theirs["host"] if theirs["mode"] in ("name", "ip") else _cloud_name(oinv) if theirs["mode"] == "ddns" else ""
            ka = int(r["keepalive"])
            if mine["mode"] == "none" and not ka:
                ka = 25            # behind CGNAT without keepalive the peer would never reach us
            name = iface(r["slug"], i)
            paths.append({"iface": name, "port": int(mine["port"]), "address": addr, "peer_ip": peer_ip, "net": p["net"],
                          "peer_key": okeys.get(name) or None, "host": host, "host_wanted": theirs["mode"] != "none",
                          "eport": int(theirs["port"]), "keepalive": ka, "distance": i + 1,
                          "table": tables.get(mine["wan"]) if mine.get("wan") else None, "wan": mine.get("wan")})
        out.append({"slug": r["slug"], "name": r["name"], "remote_site": oname, "zone": zone(r["slug"]),
                    "mtu": int(r["mtu"]), "monitor": r["monitor"], "probe_s": int(r["probe_s"]), "loss": int(r["loss"]),
                    "back_s": int(r["back_s"]), "local": local, "remote": remote, "paths": paths,
                    "ddns": any(p[me]["mode"] == "ddns" for p in r["paths"] or [])})
    return out


# --- gateway scripts --------------------------------------------------------------------------------------

def _rmap(d: dict) -> str:
    return "{" + ";".join(f"{q(k)}={v}" for k, v in d.items()) + "}"


def watch_script(hosts: dict[str, str], tables: dict[str, str]) -> str:
    """Every 30 s: peer name → IP; on change rewrite the endpoint; /32 routing rule via the path's uplink."""
    return f""":local hosts {_rmap({k: q(v) for k, v in hosts.items()})}
:local tables {_rmap({k: q(v) for k, v in tables.items()})}
:foreach i,h in=$hosts do={{
  :local ip ""
  :do {{ :set ip [:tostr [:resolve $h]] }} on-error={{ :log warning ("mtc-s2s: " . $i . " nelze prelozit " . $h) }}
  :if ([:len $ip] > 0) do={{
    :foreach p in=[/interface wireguard peers find where interface=$i and comment~"^mtc-s2s"] do={{
      :if ([:tostr [/interface wireguard peers get $p endpoint-address]] != $ip) do={{
        /interface wireguard peers set $p endpoint-address=$ip
        :log warning ("mtc-s2s: " . $i . " protistrana " . $h . " = " . $ip)
      }}
    }}
    :local t ($tables->$i)
    :if ([:len $t] > 0) do={{
      :local d ($ip . "/32")
      :local r [/routing rule find where comment=("mtc-s2s " . $i)]
      :if ([:len $r] = 0) do={{
        /routing rule add dst-address=$d action=lookup-only-in-table table=$t comment=("mtc-s2s " . $i)
      }} else={{
        :local x [:pick $r 0]
        :if ([:tostr [/routing rule get $x dst-address]] != $d or [:tostr [/routing rule get $x table]] != $t) do={{
          /routing rule set $x dst-address=$d table=$t
        }}
      }}
    }}
  }}
}}
"""


def fail_script(peers: dict[str, str], lim: dict[str, int], back: dict[str, int]) -> str:
    """Fast monitoring: ping the peer inside the tunnel; after `lim` consecutive losses disable the path routes, enable
    them only after `back` s of replies (otherwise a flapping link would switch back and forth)."""
    return f""":global mtcS2sLoss
:global mtcS2sOk
:if ([:typeof $mtcS2sLoss] != "array") do={{ :set mtcS2sLoss [:toarray ""] }}
:if ([:typeof $mtcS2sOk] != "array") do={{ :set mtcS2sOk [:toarray ""] }}
:local peer {_rmap({k: q(v) for k, v in peers.items()})}
:local lim {_rmap(lim)}
:local back {_rmap(back)}
:foreach i,ip in=$peer do={{
  :local got 0
  :do {{ :set got [/ping $ip count=1] }} on-error={{}}
  :local off ([:len [/ip route find where comment=("mtc-s2s " . $i) and disabled=yes]] > 0)
  :if ($got > 0) do={{
    :set ($mtcS2sLoss->$i) 0
    :if ($off) do={{
      :local t ($mtcS2sOk->$i)
      :if ([:typeof $t] != "time") do={{
        :set ($mtcS2sOk->$i) [:timestamp]
      }} else={{
        :if (([:timestamp] - $t) >= [:totime (($back->$i) . "s")]) do={{
          /ip route enable [find where comment=("mtc-s2s " . $i)]
          :set ($mtcS2sOk->$i) "-"
          :log warning ("mtc-s2s: " . $i . " up")
        }}
      }}
    }}
  }} else={{
    :set ($mtcS2sOk->$i) "-"
    :local n ($mtcS2sLoss->$i)
    :if ([:typeof $n] != "num") do={{ :set n 0 }}
    :set n ($n + 1)
    :set ($mtcS2sLoss->$i) $n
    :if ($n >= ($lim->$i) and !$off) do={{
      /ip route disable [find where comment=("mtc-s2s " . $i)]
      :log error ("mtc-s2s: " . $i . " down")
    }}
  }}
}}
"""


def _script_pairs(inv: dict, name: str, src: str | None, interval: str) -> tuple[list[tuple[str, str]], bool]:
    """Script + scheduler; the source fingerprint is in the script comment (the source is not read from the gateway)."""
    scripts = {str(r.get("name")): r for r in _rows(inv, "scripts")}
    cur = scripts.get(name)
    if src is None:
        if cur is None:
            return [], False
        return [(f'/system scheduler remove [find name="{name}"]', ""), (f'/system script remove [find name="{name}"]', "")], True
    tag = f"{COMMENT} v{hashlib.sha256((src + interval).encode()).hexdigest()[:8]}"
    if cur is not None and str(cur.get("comment") or "") == tag:
        return [], False
    if cur is None:
        return [(f'/system script add name="{name}" policy={SCRIPT_POLICY} comment="{tag}" source={q_source(src)}',
                 f'/system script remove [find name="{name}"]'),
                (f':if ([:len [/system scheduler find name="{name}"]] = 0) do={{ /system scheduler add name="{name}" '
                 f'interval={interval} policy={SCRIPT_POLICY} comment="{COMMENT}" on-event="/system script run {name}" }}',
                 f'/system scheduler remove [find name="{name}"]')], True
    return [(f'/system script set [find name="{name}"] comment="{tag}" source={q_source(src)}', ""),
            (f'/system scheduler set [find name="{name}"] interval={interval}', "")], True


# --- reconcile -------------------------------------------------------------------------------------------

def _peer_fp(p: dict, allowed: str) -> str:
    raw = f"{p['peer_key']}|{allowed}|{p['host']}|{p['eport']}|{p['keepalive']}"
    return hashlib.sha256(raw.encode()).hexdigest()[:8]


def _fw_place(chain: str) -> str:
    return f'place-before=[find comment="{FW_PREFIX}{chain} vychozi zakaz"]'


def _route_lines(e: dict, p: dict) -> list[str]:
    chk = " check-gateway=ping" if e["monitor"] == "standard" else ""
    c = f"{COMMENT} {p['iface']}"
    return [f"/ip route add dst-address={n} gateway={p['peer_ip']} distance={p['distance']}{chk} comment={q(c)}"
            for n in e["remote"]]


def _list_lines(name: str, nets: list[str], tag: str) -> list[str]:
    return [f"/ip firewall address-list add list={q(name)} address={n} comment={q(tag)}" for n in nets]


def reconcile(inv: dict, ends: list[dict], members: set) -> tuple[list[tuple[str, str]], list[str]]:
    """Links on the gateway: interfaces, addresses, peers, routes, address lists, NAT, MSS, input; removed links go.
    (step, revert) like gwcfg.reconcile."""
    pairs: list[tuple[str, str]] = []
    changes: list[str] = []
    wg = {str(w.get("name")): w for w in _rows(inv, "wg") if str(w.get("comment") or "") == COMMENT}
    addrs = {str(a.get("interface")): a for a in _rows(inv, "addresses") if str(a.get("dynamic")) not in ("true", "True")}
    peers: dict[str, list[dict]] = {}
    for p in _rows(inv, "wg_peers"):
        if str(p.get("comment") or "").startswith(COMMENT + " "):
            peers.setdefault(str(p.get("interface")), []).append(p)
    routes: dict[str, list[dict]] = {}
    for r in _rows(inv, "routes_static"):
        c = str(r.get("comment") or "")
        if c.startswith(COMMENT + " "):
            routes.setdefault(c, []).append(r)
    rules = {str(r.get("comment")) for r in _rows(inv, "routing_rules") if str(r.get("comment") or "").startswith(COMMENT + " ")}
    alists: dict[str, set[str]] = {}
    for r in _rows(inv, "fw_addrlists"):
        n = str(r.get("list") or "")
        if n.startswith("s2s-"):
            alists.setdefault(n, set()).add(str(r.get("address")))
    fw = {str(r.get("comment")): r for r in _rows(inv, "fw_filter")}
    nat = {str(r.get("comment")) for r in _rows(inv, "fw_nat")}
    mangle = {str(r.get("comment")) for r in _rows(inv, "fw_mangle")}
    want_if: dict[str, tuple[dict, dict]] = {p["iface"]: (e, p) for e in ends for p in e["paths"]}
    want_lists: dict[str, list[str]] = {}
    for e in ends:
        want_lists[remote_list(e["slug"])] = e["remote"]
        want_lists[local_list(e["slug"])] = e["local"]
    if ends:
        want_lists[ALL_LIST] = sorted({n for e in ends for n in e["remote"]})
    hosts: dict[str, str] = {}
    tables: dict[str, str] = {}
    fast_peer: dict[str, str] = {}
    fast_lim: dict[str, int] = {}
    fast_back: dict[str, int] = {}
    step = min([e["probe_s"] for e in ends if e["monitor"] == "fast"] or [1])
    for e in ends:
        label = f"spoj {e['name']} ({e['remote_site']})"
        for p in e["paths"]:
            i = p["iface"]
            cur = wg.get(i)
            if cur is None:
                pairs.append((f'/interface wireguard add name={q(i)} listen-port={p["port"]} mtu={e["mtu"]} comment="{COMMENT}"',
                              f"/interface wireguard remove [find name={q(i)}]"))
                changes.append(f"{label}: tunel {i}, port {p['port']}/udp (klíč vznikne na bráně)")
            elif str(cur.get("listen-port")) != str(p["port"]) or str(cur.get("mtu") or e["mtu"]) != str(e["mtu"]):
                pairs.append((f"/interface wireguard set [find name={q(i)}] listen-port={p['port']} mtu={e['mtu']}",
                              f"/interface wireguard set [find name={q(i)}] listen-port={cur.get('listen-port')} "
                              f"mtu={cur.get('mtu') or e['mtu']}"))
                changes.append(f"{label}: {i} port {cur.get('listen-port')} → {p['port']}")
            a = addrs.get(i)
            if a is None:
                pairs.append((f'/ip address add address={p["address"]} interface={q(i)} comment="{COMMENT}"',
                              f"/ip address remove [find interface={q(i)}]"))
            elif str(a.get("address")) != p["address"]:
                pairs.append((f"/ip address set [find interface={q(i)}] address={p['address']}",
                              f"/ip address set [find interface={q(i)}] address={q(str(a.get('address')))}"))
            if (e["zone"], i) not in members:
                pairs.append((f'/interface list member add list={q(e["zone"])} interface={q(i)} comment="mtc-fw"',
                              f"/interface list member remove [find list={q(e['zone'])} interface={q(i)}]"))
            c_in = f"{FW_PREFIX}s2s {i}"
            r_in = fw.get(c_in)
            if r_in is None:
                pairs.append((f"/ip firewall filter add chain=input action=accept protocol=udp dst-port={p['port']} "
                              f"comment={q(c_in)} {_fw_place('input')}", f"/ip firewall filter remove [find comment={q(c_in)}]"))
            elif str(r_in.get("dst-port")) != str(p["port"]):
                pairs.append((f"/ip firewall filter set [find comment={q(c_in)}] dst-port={p['port']}",
                              f"/ip firewall filter set [find comment={q(c_in)}] dst-port={r_in.get('dst-port')}"))
            # peer: once the peer's public key is known (its gateway created and reported the interface)
            allowed = ",".join([p["net"]] + e["remote"])
            fp = f"{COMMENT} {e['slug']} {_peer_fp(p, allowed)}"
            have = peers.get(i) or []
            if not p["peer_key"]:
                changes.append(f"{label}: {i} čeká na klíč protistrany – doplní se po dalším sladění")
            elif not have:
                ep = f" endpoint-address={q(p['host'])} endpoint-port={p['eport']}" if p["host"] else ""
                ka = f" persistent-keepalive={p['keepalive']}s" if p["keepalive"] else ""
                pairs.append((f"/interface wireguard peers add interface={q(i)} public-key={q(p['peer_key'])} "
                              f"allowed-address={allowed}{ep}{ka} comment={q(fp)}",
                              f'/interface wireguard peers remove [find interface={q(i)} and comment~"^{COMMENT} "]'))
                changes.append(f"{label}: {i} spojit s protistranou" + (f" ({p['host']}:{p['eport']})" if p["host"] else
                                                                       " (protistrana volá sem)"))
            elif str(have[0].get("comment")) != fp or len(have) > 1:
                old = have[0]
                ep = f"endpoint-address={q(p['host'])} endpoint-port={p['eport']}" if p["host"] else 'endpoint-address="" endpoint-port=0'
                pairs.append((f'/interface wireguard peers set [find interface={q(i)} and comment~"^{COMMENT} "] '
                              f"public-key={q(p['peer_key'])} allowed-address={allowed} {ep} "
                              f"persistent-keepalive={p['keepalive']}s comment={q(fp)}",
                              f'/interface wireguard peers set [find interface={q(i)} and comment~"^{COMMENT} "] '
                              f"public-key={q(str(old.get('public-key')))} allowed-address={q(str(old.get('allowed-address') or ''))} "
                              f"comment={q(str(old.get('comment')))}"))
                changes.append(f"{label}: {i} upravit protistranu")
            if p["host"] and p["host_wanted"]:
                hosts[i] = p["host"]
                if p["table"]:
                    tables[i] = p["table"]
            elif p["host_wanted"]:
                changes.append(f"{label}: {i} adresa protistrany zatím není známá (DDNS se teprve zapíná)")
            if p.get("wan") and not p["table"]:
                changes.append(f"{label}: {i} linka {p['wan']} nemá vlastní tabulku – tunel půjde výchozí trasou")
            c_rule = f"{COMMENT} {i}"
            if c_rule in rules and i not in tables:
                pairs.append((f"/routing rule remove [find comment={q(c_rule)}]", ""))
            # path routes: on change all of them again (the monitoring script restores the disabled/enabled state)
            c_r = f"{COMMENT} {i}"
            want_r = sorted((n, p["peer_ip"], str(p["distance"]), "ping" if e["monitor"] == "standard" else "")
                            for n in e["remote"])
            cur_r = sorted((str(x.get("dst-address")), str(x.get("gateway")), str(x.get("distance")),
                            str(x.get("check-gateway") or "")) for x in routes.get(c_r, []))
            if want_r != cur_r:
                rv = [f"/ip route add dst-address={x.get('dst-address')} gateway={x.get('gateway')} distance={x.get('distance')}"
                      + (f" check-gateway={x.get('check-gateway')}" if x.get("check-gateway") else "") + f" comment={q(c_r)}"
                      for x in routes.get(c_r, [])]
                if c_r in routes:
                    pairs.append((f"/ip route remove [find comment={q(c_r)}]", ""))
                for ln in _route_lines(e, p):
                    pairs.append((ln, ""))
                # revert runs in reverse order: new routes out, then the original ones
                for ln in rv:
                    pairs.append(("", ln))
                pairs.append(("", f"/ip route remove [find comment={q(c_r)}]"))
                if e["remote"]:
                    changes.append(f"{label}: trasy přes {i} ({', '.join(e['remote'])}, vzdálenost {p['distance']})")
            if e["monitor"] == "fast":
                fast_peer[i] = p["peer_ip"]
                fast_lim[i] = max(1, -(-e["loss"] * e["probe_s"] // step))
                fast_back[i] = e["back_s"]
        # safety net: when no path works, drop internal traffic to the peer networks (not to the internet)
        c_bh = f"{COMMENT} {e['slug']} stop"
        want_bh = sorted(e["remote"])
        cur_bh = sorted(str(x.get("dst-address")) for x in routes.get(c_bh, []))
        if want_bh != cur_bh:
            if c_bh in routes:
                pairs.append((f"/ip route remove [find comment={q(c_bh)}]", ""))
            for n in want_bh:
                pairs.append((f"/ip route add dst-address={n} blackhole=yes distance=254 comment={q(c_bh)}", ""))
            pairs.append(("", f"/ip route remove [find comment={q(c_bh)}]"))
        c_nat = f"{COMMENT} {e['slug']}"
        if c_nat not in nat:
            pairs.append((f"/ip firewall nat add chain=srcnat action=accept src-address-list={q(local_list(e['slug']))} "
                          f"dst-address-list={q(remote_list(e['slug']))} comment={q(c_nat)} place-before=0",
                          f"/ip firewall nat remove [find comment={q(c_nat)}]"))
            changes.append(f"{label}: výjimka z NAT (provoz do tunelu si nechá své adresy)")
        c_mss = f"{COMMENT} mss {e['slug']}"
        if c_mss not in mangle:
            for d in ("in", "out"):
                pairs.append((f"/ip firewall mangle add chain=forward action=change-mss new-mss=clamp-to-pmtu protocol=tcp "
                              f"tcp-flags=syn {d}-interface-list={q(e['zone'])} passthrough=yes comment={q(c_mss)}", ""))
            pairs.append(("", f"/ip firewall mangle remove [find comment={q(c_mss)}]"))
    # address lists: on change the contents again
    for name, nets in sorted(want_lists.items()):
        if set(nets) != alists.get(name, set()):
            tag = f"{COMMENT} {name}"
            if name in alists:
                pairs.append((f"/ip firewall address-list remove [find list={q(name)}]", ""))
            for ln in _list_lines(name, nets, tag):
                pairs.append((ln, ""))
            for a in sorted(alists.get(name, set())):
                pairs.append(("", f"/ip firewall address-list add list={q(name)} address={a} comment={q(tag)}"))
            pairs.append(("", f"/ip firewall address-list remove [find list={q(name)}]"))
    # removed links / paths
    slugs = {e["slug"] for e in ends}
    for i in sorted(set(wg) - set(want_if)):
        c_in, c_r = f"{FW_PREFIX}s2s {i}", f"{COMMENT} {i}"
        pairs.append((f"/interface wireguard peers remove [find interface={q(i)}]", ""))
        if c_r in routes:
            pairs.append((f"/ip route remove [find comment={q(c_r)}]", ""))
        if c_r in rules:
            pairs.append((f"/routing rule remove [find comment={q(c_r)}]", ""))
        if c_in in fw:
            pairs.append((f"/ip firewall filter remove [find comment={q(c_in)}]", ""))
        for lst, m in sorted(members):
            if m == i:
                pairs.append((f"/interface list member remove [find list={q(lst)} interface={q(i)}]", ""))
        if i in addrs:
            pairs.append((f"/ip address remove [find interface={q(i)}]", ""))
        pairs.append((f"/interface wireguard remove [find name={q(i)}]", ""))
        changes.append(f"tunel {i}: zrušit (klíč zanikne – nový spoj dostane nový)")
    for c in sorted(set(routes)):
        m = re.fullmatch(rf"{COMMENT} ([a-z0-9]+) stop", c)
        if m and m.group(1) not in slugs:
            pairs.append((f"/ip route remove [find comment={q(c)}]", ""))
    for c in sorted(nat):
        m = re.fullmatch(rf"{COMMENT} ([a-z0-9]+)", c)
        if m and m.group(1) not in slugs:
            pairs.append((f"/ip firewall nat remove [find comment={q(c)}]", ""))
    for c in sorted(mangle):
        m = re.fullmatch(rf"{COMMENT} mss ([a-z0-9]+)", c)
        if m and m.group(1) not in slugs:
            pairs.append((f"/ip firewall mangle remove [find comment={q(c)}]", ""))
    for name in sorted(set(alists) - set(want_lists)):
        pairs.append((f"/ip firewall address-list remove [find list={q(name)}]", ""))
    sp, sch = _script_pairs(inv, WATCH, watch_script(hosts, tables) if hosts else None, "30s")
    pairs += sp
    if sch and hosts:
        changes.append("spoje: skript brány hlídá adresu protistrany za jménem (DDNS) a přepíše ji sám")
    fp_, fch = _script_pairs(inv, FAIL, fail_script(fast_peer, fast_lim, fast_back) if fast_peer else None, f"{step}s")
    pairs += fp_
    if fch and fast_peer:
        changes.append(f"spoje: rychlé hlídání cest (ping v tunelu každých {step} s)")
    return pairs, changes


# --- pohled a stav ------------------------------------------------------------------------------------------

def _age_s(v: Any) -> int | None:
    """last-handshake from RouterOS (`1m23s`, `2d3h`…) → seconds; None = never."""
    s = str(v or "").strip()
    if not s:
        return None
    total, num = 0, ""
    for ch in s:
        if ch.isdigit():
            num += ch
            continue
        mult = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}.get(ch)
        if mult is None or not num:
            return None
        total += int(num) * mult
        num = ""
    return total if not num else None


def path_state(inv: dict, ifc: str) -> dict:
    """Path state on one gateway: handshake, active route, disabled by the monitoring script."""
    peer = next((p for p in _rows(inv, "wg_peers") if str(p.get("interface")) == ifc), None)
    rs = [r for r in _rows(inv, "routes_static") if str(r.get("comment") or "") == f"{COMMENT} {ifc}"]
    hs = _age_s(peer.get("last-handshake")) if peer else None
    return {"peer": peer is not None, "handshake_s": hs, "up": hs is not None and hs < 180,
            "active": any(str(r.get("active")).lower() == "true" for r in rs),
            "off": any(str(r.get("disabled")).lower() == "true" for r in rs),
            "endpoint": (peer or {}).get("current-endpoint-address") or None,
            "rx": (peer or {}).get("rx"), "tx": (peer or {}).get("tx")}


def view(tx: Tx, site_id: Any) -> dict:
    """For Settings → VPN → Site to site: the site's links with the state of both sides, sites for a new link."""
    from . import inventory
    from .wanscen import link_tables

    me_gw = _gateway(tx, site_id)
    sites = []
    for r in tx.fetchall("SELECT id, name FROM site WHERE id <> %(s)s ORDER BY name", {"s": str(site_id)}):
        sites.append({"id": str(r["id"]), "name": r["name"], "managed": _gateway(tx, r["id"]) is not None,
                      "wans": sorted(link_tables(tx, r["id"]))})
    links = []
    invs: dict[str, dict] = {}

    def inv_of(sid: Any) -> dict:
        k = str(sid)
        if k not in invs:
            g = _gateway(tx, sid)
            invs[k] = inventory.load(tx, g["id"], ["wg_peers", "routes_static", "cloud"]) if g else {}
        return invs[k]

    for r in tx.fetchall("""SELECT l.*, sa.name AS a_name, sb.name AS b_name FROM s2s_link l
                            JOIN site sa ON sa.id = l.site_a JOIN site sb ON sb.id = l.site_b
                            WHERE l.site_a = %(s)s OR l.site_b = %(s)s ORDER BY l.name""", {"s": str(site_id)}):
        paths = []
        for i, p in enumerate(r["paths"] or []):
            ifc = iface(r["slug"], i)
            pa, pb = path_state(inv_of(r["site_a"]), ifc), path_state(inv_of(r["site_b"]), ifc)
            ddns = {s: _cloud_name(inv_of(r[f"site_{s}"])) for s in ("a", "b") if p[s]["mode"] == "ddns"}
            paths.append({**p, "iface": ifc, "state": {"a": pa, "b": pb}, "ddns": ddns})
        up = [x for x in paths if x["state"]["a"]["up"] or x["state"]["b"]["up"]]
        via = next((x["iface"] for x in paths if x["state"]["a"]["active"] and not x["state"]["a"]["off"]), None)
        links.append({"id": str(r["id"]), "name": r["name"], "slug": r["slug"], "zone": zone(r["slug"]),
                      "site_a": {"id": str(r["site_a"]), "name": r["a_name"]}, "site_b": {"id": str(r["site_b"]), "name": r["b_name"]},
                      "me": "a" if str(r["site_a"]) == str(site_id) else "b", "paths": paths, "mtu": r["mtu"],
                      "keepalive": r["keepalive"], "monitor": r["monitor"], "probe_s": r["probe_s"], "loss": r["loss"],
                      "back_s": r["back_s"], "enabled": r["enabled"],
                      "status": "off" if not r["enabled"] else "down" if not up else
                      "backup" if len(paths) > 1 and via and via != paths[0]["iface"] else "up",
                      "via": via, "lists": [remote_list(r["slug"]), local_list(r["slug"]), ALL_LIST]})
    return {"managed": me_gw is not None, "wans": sorted(link_tables(tx, site_id)), "sites": sites, "links": links,
            "defaults": DEFAULTS}


def alerts(tx: Tx) -> list[dict]:
    """Link down (no path has a handshake within 3 min) / running over the backup path. Reported on the side A gateway."""
    from . import inventory

    out = []
    for r in tx.fetchall("SELECT * FROM s2s_link WHERE enabled"):
        ga, gb = _gateway(tx, r["site_a"]), _gateway(tx, r["site_b"])
        if not ga or not gb:
            continue
        ia = inventory.load(tx, ga["id"], ["wg_peers", "routes_static"])
        paths = [(iface(r["slug"], i), path_state(ia, iface(r["slug"], i))) for i in range(len(r["paths"] or []))]
        if not any(s["peer"] for _i, s in paths):
            continue            # the link is still being set up (the peer waits for the other side's key)
        base = {"tenant_id": r["tenant_id"], "device_id": str(ga["id"]), "subject": str(r["id"])}
        if not any(s["up"] for _i, s in paths):
            out.append({**base, "kind": "s2s_down", "severity": "critical",
                        "message": f"Spoj {r['name']}: žádná cesta neodpovídá (WireGuard bez handshake přes 3 min)"})
        elif len(paths) > 1 and (paths[0][1]["off"] or not paths[0][1]["up"]) and paths[1][1]["up"]:
            out.append({**base, "kind": "s2s_backup", "severity": "warning",
                        "message": f"Spoj {r['name']}: hlavní cesta neodpovídá, provoz jede po záložní ({paths[1][0]})"})
    return out
