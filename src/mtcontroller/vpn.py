"""VPN for clients – WireGuard on the site's managed gateway (mockup 44).

- Server = interface `wg-<slug>` with its own port and address pool; its name is the firewall zone `VPN-<SLUG>`
  (interface list). The interface, address, zone, input rule and MSS adjustment are managed by the gateway reconcile
  (gwcfg).
- Client = a peer with a public key, PSK and a fixed /32 address; it is automatically in the address lists
  `wg-<server>-<client>` and `wg-<server>` – in the zone matrix a rule can target one client or the whole server.
- The client's private key is created in the browser and the controller never has it. The PSK is in the DB only
  encrypted (SecretBox, context bound to the client) and is substituted into the script only on delivery to the
  gateway (token).
- The client configuration has exactly the networks it may reach (by the zone matrix). When rules or networks change,
  the configuration is "outdated" – a new configuration = a new key (the controller does not have the private key).
- Validity: the gateway disables the client at the date by itself (scheduler), even without the controller.
"""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import ipaddress
import re
import unicodedata
from typing import Any

from .db import Database, Tx, tenant_scope
from .routeros import q
from .security import SealedSecret, SecretBox
from .services import NotFound, ServiceError, _s, audit

NAME_RE = re.compile(r"^[^\x00-\x1f\"\\$?]{1,40}$")
PERSON_RE = re.compile(r"^[^\x00-\x1f\"\\$?]{1,60}$")
SLUG_RE = re.compile(r"^[a-z][a-z0-9]{0,11}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
RESERVED_PORTS = {8291, 8728, 8729, 8080, 22, 23, 53, 67, 68, 123, 161, 500, 1701, 4500, 1194, 1723, 5678, 20561}
PSK_TOKEN = "__MTC_WGPSK_{}__"
PSK_RE = re.compile(r"__MTC_WGPSK_([0-9a-f]{32})__")
PEER_PREFIX = "mtc-vpn "
MAX_SERVERS = 8


def slugify(text: str, maxlen: int) -> str:
    s = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode().lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s[:maxlen].strip("-")


def iface(slug: str) -> str:
    return f"wg-{slug}"


def zone(slug: str) -> str:
    return f"VPN-{slug.upper()}"


def client_list(server_slug: str, client_slug: str) -> str:
    return f"wg-{server_slug}-{client_slug}"


def peer_comment(client_id: Any) -> str:
    return PEER_PREFIX + str(client_id).replace("-", "")


def _key(v: Any, what: str) -> str:
    s = str(v or "").strip()
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 32 or len(s) != 44:
        raise ServiceError(f"{what}: očekávám 32 bajtů v base64")
    return s


def _ctx(client_id: Any) -> bytes:
    return f"vpn_client:{client_id}:psk".encode()


# --- servery -------------------------------------------------------------------------------------------------

def _site_nets(tx: Tx, site_id: Any) -> list[ipaddress.IPv4Network]:
    from .takeover import load_intent

    out = []
    for n in (load_intent(tx, site_id) or {}).get("networks") or []:
        try:
            out.append(ipaddress.IPv4Network(str(n.get("subnet")), strict=False))
        except ValueError:
            continue
    return out


def gateway_of(tx: Tx, site_id: Any) -> dict:
    """The site's managed gateway (VPN only goes where the controller manages the firewall)."""
    from .takeover import _zone_gateway

    _gw, d, why = _zone_gateway(tx, site_id)
    if why:
        raise ServiceError(why)
    return d


def validate_server(data: Any, tx: Tx, site_id: Any, server_id: Any = None) -> dict:
    if not isinstance(data, dict):
        raise ServiceError("server musí být objekt")
    name = str(data.get("name") or "").strip()
    if not NAME_RE.fullmatch(name):
        raise ServiceError("název serveru: 1–40 znaků bez uvozovek")
    slug = str(data.get("slug") or "").strip().lower() or slugify(name, 12).replace("-", "")
    if not SLUG_RE.fullmatch(slug):
        raise ServiceError("zkratka serveru: malá písmena a číslice, začíná písmenem, nejvýš 12 (bude z ní zóna VPN-…)")
    try:
        port = int(data.get("port"))
    except (TypeError, ValueError):
        raise ServiceError("port serveru: číslo 1024–65535") from None
    if not 1024 <= port <= 65535 or port in RESERVED_PORTS:
        raise ServiceError(f"port {port} nejde použít (1024–65535, ne porty služeb brány)")
    try:
        pool = ipaddress.IPv4Network(str(data.get("pool") or "").strip(), strict=True)
    except ValueError:
        raise ServiceError("pool adres: podsíť jako 10.250.4.0/24") from None
    if not 16 <= pool.prefixlen <= 29 or not pool.is_private:
        raise ServiceError("pool adres: neveřejná podsíť /16 až /29")
    for n in _site_nets(tx, site_id):
        if pool.overlaps(n):
            raise ServiceError(f"pool {pool} se překrývá se sítí lokality {n}")
    for r in tx.fetchall("""SELECT name, pool::text AS pool, port, slug FROM vpn_server WHERE site_id = %(s)s
                            AND id IS DISTINCT FROM %(i)s""", {"s": str(site_id), "i": _s(server_id)}):
        if pool.overlaps(ipaddress.IPv4Network(r["pool"])):
            raise ServiceError(f"pool {pool} se překrývá se serverem {r['name']}")
        if r["port"] == port:
            raise ServiceError(f"port {port} už má server {r['name']}")
        if r["slug"] == slug:
            raise ServiceError(f"zkratku {slug} už má server {r['name']}")
    for r in tx.fetchall("""SELECT name, site_a, paths FROM s2s_link WHERE site_a = %(s)s OR site_b = %(s)s""",
                         {"s": str(site_id)}):
        side = "a" if str(r["site_a"]) == str(site_id) else "b"
        if any(str((p.get(side) or {}).get("port")) == str(port) for p in r["paths"] or []):
            raise ServiceError(f"port {port} už má spoj mezi lokalitami {r['name']}")
    mode = data.get("mode") or "split"
    if mode not in ("split", "full"):
        raise ServiceError("co jde přes VPN: split nebo full")
    emode = data.get("endpoint_mode") or "name"
    if emode not in ("ddns", "name", "ip"):
        raise ServiceError("adresa pro připojení: DDNS, jméno DNS nebo IP adresa")
    endpoint = str(data.get("endpoint") or "").strip()
    if emode == "ddns":
        endpoint = ""          # the name is filled in by the gateway (IP Cloud) – the controller reads it from the inventory
    elif emode == "ip":
        try:
            a = ipaddress.IPv4Address(endpoint)
        except ValueError:
            raise ServiceError("adresa pro připojení: veřejná IPv4 adresa brány") from None
        if not a.is_global:
            raise ServiceError("adresa pro připojení: musí být veřejná IPv4 (ne vnitřní ani CGNAT 100.64.0.0/10)")
    elif not endpoint or not HOST_RE.fullmatch(endpoint) or _is_ipv4(endpoint):
        raise ServiceError("adresa pro připojení: jméno DNS, třeba vpn.firma.cz (pro adresu zvol „IP adresa“)")
    mail_via = str(data.get("mail_via") or "").strip()
    if len(mail_via) > 60:
        raise ServiceError("e-mailový cíl: nejvýš 60 znaků")
    dns = str(data.get("dns") or "").strip()
    if dns:
        try:
            ipaddress.IPv4Address(dns)
        except ValueError:
            raise ServiceError("DNS pro klienty: IPv4 adresa") from None
    try:
        mtu = int(data.get("mtu") or 1420)
    except (TypeError, ValueError):
        mtu = 0
    if not 1280 <= mtu <= 1500:
        raise ServiceError("MTU 1280–1500")
    on_misuse = data.get("on_misuse") or "alert"
    if on_misuse not in ("alert", "disable"):
        raise ServiceError("při podezření: alert nebo disable")
    return {"name": name, "slug": slug, "port": port, "pool": str(pool), "mode": mode, "endpoint": endpoint,
            "endpoint_mode": emode, "mail_via": mail_via, "dns": dns, "mtu": mtu, "admin": bool(data.get("admin")), "svc_dns": data.get("svc_dns", True) is not False,
            "svc_ping": data.get("svc_ping", True) is not False, "on_misuse": on_misuse}


def _is_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
        return True
    except ValueError:
        return False


def pool_gateway(pool: str) -> str:
    """The gateway address in the pool (the first usable) with a prefix – the wg-… interface"""
    n = ipaddress.IPv4Network(pool)
    return f"{n.network_address + 1}/{n.prefixlen}"


def model_servers(tx: Tx, site_id: Any) -> list[dict]:
    """Servers for the gateway model (gwcfg): zone, interface, port, address, MTU, management."""
    return [{"name": r["name"], "slug": r["slug"], "zone": zone(r["slug"]), "iface": iface(r["slug"]), "port": r["port"],
             "address": pool_gateway(r["pool"]), "pool": r["pool"], "mtu": r["mtu"], "admin": r["admin"],
             "svc_dns": r["svc_dns"], "svc_ping": r["svc_ping"], "on_misuse": r["on_misuse"], "ddns": r["endpoint_mode"] == "ddns"}
            for r in tx.fetchall("""SELECT name, slug, port, pool::text AS pool, mtu, admin, svc_dns, svc_ping, on_misuse, endpoint_mode
                                    FROM vpn_server
                                    WHERE site_id = %(s)s ORDER BY created_at""", {"s": str(site_id)})]


def save_server(db: Database, tenant_id: Any, site_id: Any, data: Any, server_id: Any = None, user_id: Any = None,
                ip: str | None = None) -> dict:
    """A new or edited server. The deployment (gateway reconcile) is started by the caller."""
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        old = None
        if server_id is not None:
            old = tx.fetchone("SELECT * FROM vpn_server WHERE id = %(i)s AND site_id = %(s)s", {"i": str(server_id), "s": str(site_id)})
            if not old:
                raise NotFound("server neexistuje")
        elif int(tx.fetchone("SELECT count(*) AS n FROM vpn_server WHERE site_id = %(s)s", {"s": str(site_id)})["n"]) >= MAX_SERVERS:
            raise ServiceError(f"nejvýš {MAX_SERVERS} serverů na bránu")
        v = validate_server(data, tx, site_id, server_id)
        if old is not None:
            if v["slug"] != old["slug"]:
                raise ServiceError("zkratku serveru nejde změnit (rozhraní, zóna a seznamy adres na ní stojí)")
            if v["pool"] != str(old["pool"]) and tx.fetchone(
                    "SELECT 1 FROM vpn_client WHERE server_id = %(i)s AND state = 'active'", {"i": str(server_id)}):
                raise ServiceError("pool nejde změnit, dokud má server klienty")
            tx.execute("""UPDATE vpn_server SET name = %(name)s, port = %(port)s, pool = %(pool)s, mode = %(mode)s,
                              endpoint = %(endpoint)s, endpoint_mode = %(endpoint_mode)s, mail_via = %(mail_via)s, dns = %(dns)s, mtu = %(mtu)s, admin = %(admin)s,
                              svc_dns = %(svc_dns)s, svc_ping = %(svc_ping)s, on_misuse = %(on_misuse)s
                          WHERE id = %(i)s""", {**v, "i": str(server_id)})
            sid = str(server_id)
        else:
            sid = str(tx.fetchone(
                """INSERT INTO vpn_server (tenant_id, site_id, name, slug, port, pool, mode, endpoint, endpoint_mode, mail_via,
                                           dns, mtu, admin, svc_dns, svc_ping, on_misuse, created_by)
                   VALUES (%(t)s, %(s)s, %(name)s, %(slug)s, %(port)s, %(pool)s, %(mode)s, %(endpoint)s, %(endpoint_mode)s,
                           %(mail_via)s, %(dns)s, %(mtu)s,
                           %(admin)s, %(svc_dns)s, %(svc_ping)s, %(on_misuse)s, %(u)s) RETURNING id""",
                {**v, "t": str(tenant_id), "s": str(site_id), "u": _s(user_id)})["id"])
        audit(tx, "vpn.server_save", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={k: (str(old[k]) if k == "pool" else old[k]) for k in v} if old else None, after={**v, "id": sid}, ip=ip)
    return {"id": sid, "device_id": str(d["id"]), **v}


def delete_server(db: Database, tenant_id: Any, site_id: Any, server_id: Any, user_id: Any = None,
                  ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        old = tx.fetchone("SELECT name, slug FROM vpn_server WHERE id = %(i)s AND site_id = %(s)s", {"i": str(server_id), "s": str(site_id)})
        if not old:
            raise NotFound("server neexistuje")
        if tx.fetchone("SELECT 1 FROM vpn_client WHERE server_id = %(i)s AND state = 'active'", {"i": str(server_id)}):
            raise ServiceError("server má klienty – nejdřív je zruš")
        tx.execute("DELETE FROM vpn_server WHERE id = %(i)s", {"i": str(server_id)})
        audit(tx, "vpn.server_delete", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"name": old["name"], "slug": old["slug"]}, ip=ip)
    return {"device_id": str(d["id"])}


# --- where the client may go (networks into the configuration) ------------------------------------------------------------------

def allowed_for(tx: Tx, site_id: Any, server: dict, client_slug: str) -> list[str]:
    """Networks the client may reach by the zone matrix (default state + edits + exceptions for the client / server)."""
    from . import gwcfg
    from .takeover import load_gateway, load_intent

    if server["mode"] == "full":
        return ["0.0.0.0/0"]
    my_zone = zone(server["slug"])
    mine = {None, f"list:{iface(server['slug'])}", f"list:{client_list(server['slug'], client_slug)}"}
    zones: dict[str, list[str]] = {gwcfg.WAN_ZONE: []}
    for n in (load_intent(tx, site_id) or {}).get("networks") or []:
        if n.get("subnet"):
            try:
                net = str(ipaddress.IPv4Network(str(n["subnet"]), strict=False))
            except ValueError:
                continue
            zones.setdefault(gwcfg.ZONE_OF.get(str(n.get("purpose") or "lan"), "OTHER"), []).append(net)
    for s in model_servers(tx, site_id):
        zones.setdefault(s["zone"], []).append(s["pool"])
    cells = {k: {"action": a, "exceptions": []} for k, a in gwcfg.default_policies(zones).items()}
    for key, o in ((load_gateway(tx, site_id) or {}).get("policy") or {}).items():
        src, _sep, dst = key.partition(">")
        if (src, dst) in cells:
            cells[(src, dst)] = o
    out: list[ipaddress.IPv4Network] = [ipaddress.IPv4Network(server["pool"])]
    for z, nets in zones.items():
        if z in (my_zone, gwcfg.WAN_ZONE):
            continue
        c = cells.get((my_zone, z)) or {"action": "drop", "exceptions": []}
        if c["action"] == "accept":
            out += [ipaddress.IPv4Network(x) for x in nets]
            continue
        for e in c.get("exceptions") or []:
            src = e.get("src")
            if src not in mine and not (src and not str(src).startswith("list:") and _covers_pool(src, server["pool"])):
                continue
            if e.get("dst"):
                out.append(ipaddress.IPv4Network(str(e["dst"]), strict=False))
            else:
                out += [ipaddress.IPv4Network(x) for x in nets]
    return [str(n) for n in ipaddress.collapse_addresses(out)]


def _covers_pool(src: str, pool: str) -> bool:
    try:
        return ipaddress.IPv4Network(pool).subnet_of(ipaddress.IPv4Network(str(src), strict=False))
    except (ValueError, TypeError):
        return False


# --- klienti ------------------------------------------------------------------------------------------------

def _server(tx: Tx, site_id: Any, server_id: Any) -> dict:
    s = tx.fetchone("""SELECT id, name, slug, port, pool::text AS pool, mode, endpoint, endpoint_mode, mail_via, dns, mtu,
                              on_misuse FROM vpn_server
                       WHERE id = %(i)s AND site_id = %(s)s""", {"i": str(server_id), "s": str(site_id)})
    if not s:
        raise NotFound("server neexistuje")
    return s


def endpoint_host(tx: Tx, server: dict, device_id: Any) -> str:
    """Connect address for the client configuration: for DDNS the name the gateway reports from IP Cloud."""
    from . import gwcfg, inventory

    if server.get("endpoint_mode") != "ddns":
        return server["endpoint"]
    c = gwcfg.cloud_of(inventory.load(tx, device_id, ["cloud"]))
    name = str((c or {}).get("dns-name") or "")
    if not gwcfg.cloud_on(c) or not HOST_RE.fullmatch(name):
        raise ServiceError("brána zatím nehlásí jméno IP Cloud (DDNS) – počkej, až se zapnutí IP Cloud nasadí a brána "
                           "načte inventuru, nebo zvol jméno DNS či IP adresu")
    return name


EMAIL_RE = re.compile(r"^[^@\s\"<>,;()\\]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def _email(v: Any) -> str | None:
    s = str(v or "").strip()
    if not s:
        return None
    if len(s) > 254 or not EMAIL_RE.fullmatch(s):
        raise ServiceError("e-mail klienta: adresa jako jana@firma.cz")
    return s


def _rotate(v: Any, email: str | None) -> int | None:
    if v in (None, "", 0, "0"):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = 0
    if not 30 <= n <= 730:
        raise ServiceError("výměna klíče: každých 30–730 dní")
    if not email:
        raise ServiceError("výměna klíče potřebuje e-mail klienta (odkaz na nový klíč jde e-mailem)")
    return n


def _free_address(tx: Tx, server: dict) -> str:
    used = {str(r["a"]) for r in tx.fetchall("""SELECT host(address) AS a FROM vpn_client
                                                 WHERE server_id = %(i)s AND state = 'active'""", {"i": str(server["id"])})}
    net = ipaddress.IPv4Network(server["pool"])
    gw = net.network_address + 1
    for h in net.hosts():
        if h != gw and str(h) not in used:
            return str(h)
    raise ServiceError(f"pool {net} je plný")


DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def validate_hours(v: Any) -> dict | None:
    """Usual connection time: {days, from, to, enforce}. enforce = outside the time the gateway drops the client's traffic."""
    if not v:
        return None
    if not isinstance(v, dict):
        raise ServiceError("doba připojení musí být objekt")
    days = [d for d in DAYS if d in (v.get("days") or [])]
    if not days:
        raise ServiceError("doba připojení: aspoň jeden den")
    f, t = str(v.get("from") or ""), str(v.get("to") or "")
    if not HHMM_RE.match(f) or not HHMM_RE.match(t) or f >= t:
        raise ServiceError("doba připojení: od–do jako 07:00–18:00 (od menší než do)")
    return {"days": days, "from": f, "to": t, "enforce": bool(v.get("enforce"))}


def _ros_time(hhmm: str) -> str:
    h, m = int(hhmm[:2]), int(hhmm[3:])
    return f"{h}h{m}m" if m else f"{h}h"


def _limit(v: Any) -> int | None:
    if v in (None, "", 0, "0"):
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = 0
    if not 1 <= n <= 10000:
        raise ServiceError("limit rychlosti: 1–10000 Mb/s (prázdné = bez limitu)")
    return n


def _extra_lines(c: dict) -> list[str]:
    """Client extras on the gateway: validity (scheduler), rate limit (queue), usual time (chain in forward)."""
    cm = peer_comment(c["id"])
    hexid = str(c["id"]).replace("-", "")
    a = str(c["address"]).split("/")[0]
    L = []
    if c.get("expires_at"):
        when = c["expires_at"].astimezone(dt.timezone.utc) if isinstance(c["expires_at"], dt.datetime) else c["expires_at"]
        ev = (f'/interface wireguard peers disable [find comment="{cm}"]; '
              f':log warning "mtc-vpn: klient {c["slug"]} - platnost vyprsela"')
        L.append(f'/system scheduler add name="mtc-vpn-{hexid[:12]}" start-date={when:%Y-%m-%d} start-time={when:%H:%M:%S} '
                 f'interval=0 comment="{cm}" on-event={q(ev)}')
    if c.get("limit_mbps"):
        n = int(c["limit_mbps"])
        L.append(f'/queue simple add name="mtc-vpn-{hexid[:12]}" target={a}/32 max-limit={n}M/{n}M comment="{cm}"')
    h = c.get("hours")
    if h and h.get("enforce"):
        ch = f"mtc-vpn-h-{hexid[:12]}"
        tm = f'{_ros_time(h["from"])}-{_ros_time(h["to"])},{",".join(h["days"])}'
        L.append(f'/ip firewall filter add chain={ch} action=return time={tm} comment="{cm}"')
        L.append(f'/ip firewall filter add chain={ch} action=drop comment="{cm}"')
        jump = f'/ip firewall filter add chain=forward action=jump jump-target={ch} src-address={a} comment="{cm}"'
        L.append(f':if ([:len [/ip firewall filter find comment="mtc-fw: fasttrack"]] > 0) do={{ {jump} '
                 f'place-before=[find comment="mtc-fw: fasttrack"] }} else={{ {jump} }}')
    return L


def _extra_remove(c: dict) -> list[str]:
    cm = peer_comment(c["id"])
    return [f'/system scheduler remove [find comment="{cm}"]', f'/queue simple remove [find comment="{cm}"]',
            f'/ip firewall filter remove [find comment="{cm}"]']


def _peer_lines(server: dict, c: dict) -> list[str]:
    cm = peer_comment(c["id"])
    hexid = str(c["id"]).replace("-", "")
    a = str(c["address"]).split("/")[0]
    return [f'/interface wireguard peers add interface={q(iface(server["slug"]))} public-key={q(c["public_key"])} '
            f'preshared-key="{PSK_TOKEN.format(hexid)}" allowed-address={a}/32 comment="{cm}"',
            f'/ip firewall address-list add list={q(client_list(server["slug"], c["slug"]))} address={a} comment="{cm}"',
            f'/ip firewall address-list add list={q(iface(server["slug"]))} address={a} comment="{cm}"'] + _extra_lines(c)


def _remove_lines(c: dict) -> list[str]:
    cm = peer_comment(c["id"])
    return [f'/interface wireguard peers remove [find comment="{cm}"]',
            f'/ip firewall address-list remove [find comment="{cm}"]'] + _extra_remove(c)


def _plan(tx: Tx, tenant_id: Any, device_id: Any, summary: str, changes: dict, apply: list[str], revert: list[str],
          user_id: Any) -> int:
    from . import inventory
    from .plans import CONFIRM_MINUTES, basis_for

    inv = inventory.load(tx, device_id)
    return tx.fetchone(
        """INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, revert_script,
                                    confirm_minutes, basis_sha, created_by)
           VALUES (%(t)s, %(d)s, 'vpn', %(sum)s, %(chg)s, %(sc)s, %(rv)s, %(cm)s, %(b)s, %(u)s) RETURNING id""",
        {"t": str(tenant_id), "d": str(device_id), "sum": summary[:500], "chg": changes,
         "sc": "\n".join(apply) + "\n", "rv": "\n".join(revert) + "\n", "cm": CONFIRM_MINUTES,
         "b": basis_for("vpn", inv), "u": _s(user_id)})["id"]


def _when(v: Any) -> dt.datetime | None:
    if v in (None, ""):
        return None
    try:
        d = dt.date.fromisoformat(str(v)[:10])
    except ValueError:
        raise ServiceError("platnost: datum RRRR-MM-DD") from None
    if d <= dt.date.today():
        raise ServiceError("platnost musí být v budoucnu")
    return dt.datetime.combine(d, dt.time(23, 59, 59), dt.timezone.utc)


def _who(data: dict) -> tuple[str, str]:
    person = str(data.get("person") or "").strip()
    device = str(data.get("device") or "").strip()
    if not PERSON_RE.fullmatch(person) or (device and not NAME_RE.fullmatch(device)):
        raise ServiceError("jméno: 1–60 znaků, zařízení nejvýš 40, bez uvozovek")
    return person, device


def _replaced(tx: Tx, server_id: Any, replaces: Any) -> dict | None:
    if not replaces:
        return None
    r = tx.fetchone("""SELECT id, person, device, expires_at, limit_mbps, hours, email, rotate_days FROM vpn_client
                       WHERE id = %(i)s AND server_id = %(s)s AND state = 'active'""", {"i": str(replaces), "s": str(server_id)})
    if not r:
        raise ServiceError("nahrazovaný klient neexistuje nebo už je zrušený")
    return r


def _create_client(tx: Tx, box: SecretBox, tenant_id: Any, site_id: Any, d: dict, server: dict, person: str, device: str,
                   pub: str, psk: bytes, expires: Any, limit: int | None, hours: dict | None, replaces: Any,
                   user_id: Any, ip: str | None, via: str, email: str | None = None, rotate_days: int | None = None) -> dict:
    if tx.fetchone("SELECT 1 FROM vpn_client WHERE public_key = %(k)s AND state = 'active'", {"k": pub}):
        raise ServiceError("tento klíč už má jiný klient")
    endpoint = endpoint_host(tx, server, d["id"])
    base = slugify(f"{person}-{device}" if device else person, 36) or "klient"
    slug, n = base, 2
    while tx.fetchone("SELECT 1 FROM vpn_client WHERE server_id = %(i)s AND slug = %(g)s AND state = 'active'",
                      {"i": str(server["id"]), "g": slug}):
        slug, n = f"{base[:36]}-{n}", n + 1
    addr = _free_address(tx, server)
    allowed = allowed_for(tx, site_id, server, slug)
    # the slug of a removed client may be reused (the unique index is only for active ones) – rename the old row
    tx.execute("""UPDATE vpn_client SET slug = left(slug, 30) || '-x' || left(replace(id::text, '-', ''), 6)
                  WHERE server_id = %(i)s AND slug = %(g)s AND state = 'revoked'""", {"i": str(server["id"]), "g": slug})
    c = tx.fetchone(
        """INSERT INTO vpn_client (tenant_id, server_id, person, device, slug, address, public_key, allowed, expires_at,
                                   limit_mbps, hours, replaces, email, rotate_days, created_by)
           VALUES (%(t)s, %(s)s, %(p)s, %(dv)s, %(g)s, %(a)s, %(k)s, %(al)s, %(e)s, %(l)s, %(h)s, %(r)s, %(m)s, %(rd)s, %(u)s)
           RETURNING id, slug, host(address) AS address, public_key, expires_at, limit_mbps, hours""",
        {"t": str(tenant_id), "s": str(server["id"]), "p": person, "dv": device, "g": slug, "a": addr + "/32",
         "k": pub, "al": ",".join(allowed), "e": expires, "l": limit, "h": hours, "r": _s(replaces), "m": email,
         "rd": rotate_days, "u": _s(user_id)})
    sealed = box.seal(psk, _ctx(c["id"]))
    tx.execute("UPDATE vpn_client SET psk_enc = %(e)s, psk_kv = %(v)s WHERE id = %(i)s",
               {"e": sealed.wrapped_key + sealed.ciphertext, "v": sealed.key_version, "i": str(c["id"])})
    pid = _plan(tx, tenant_id, d["id"], f"VPN {server['name']}: nový klient {person}" + (f" · {device}" if device else ""),
                {"vpn": "add", "client": str(c["id"])}, _peer_lines(server, c), _remove_lines(c), user_id)
    audit(tx, "vpn.client_add", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
          after={"client": str(c["id"]), "server": server["name"], "person": person, "device": device, "address": addr,
                 "expires": expires.isoformat() if expires else None, "limit": limit, "hours": hours,
                 "replaces": _s(replaces), "via": via, "email": email, "rotate_days": rotate_days, "plan_id": pid}, ip=ip)
    return {"id": str(c["id"]), "slug": slug, "address": addr, "allowed": allowed, "plan_id": pid,
            "device_id": str(d["id"]), "dns": server["dns"] or pool_gateway(server["pool"]).split("/")[0],
            "endpoint": f"{endpoint}:{server['port']}", "mtu": server["mtu"]}


def add_client(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, server_id: Any, data: Any,
               user_id: Any = None, ip: str | None = None) -> dict:
    """A new client on the spot: public key and PSK from the browser, an address from the pool, a plan for the gateway (with a safeguard).
    `replaces` = a new configuration instead of the old one – the old client is removed when the new one first connects (at most 7 days)."""
    if not isinstance(data, dict):
        raise ServiceError("klient musí být objekt")
    person, device = _who(data)
    pub = _key(data.get("public_key"), "veřejný klíč")
    psk = base64.b64decode(_key(data.get("psk"), "předsdílený klíč"))
    expires, limit, hours = _when(data.get("expires")), _limit(data.get("limit_mbps")), validate_hours(data.get("hours"))
    email = _email(data.get("email"))
    rotate = _rotate(data.get("rotate_days"), email)
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        server = _server(tx, site_id, server_id)
        old = _replaced(tx, server_id, data.get("replaces"))
        if old and "email" not in data:
            email, rotate = old["email"], old["rotate_days"]
        return _create_client(tx, box, tenant_id, site_id, d, server, person, device, pub, psk, expires, limit, hours,
                              data.get("replaces"), user_id, ip, "na místě", email, rotate)


def update_client(db: Database, tenant_id: Any, site_id: Any, client_id: Any, data: Any, user_id: Any = None,
                  ip: str | None = None) -> dict:
    """Change of validity, rate limit and usual time (the extras on the gateway are replaced, the peer stays)."""
    if not isinstance(data, dict):
        raise ServiceError("úprava musí být objekt")
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        c = tx.fetchone("""SELECT c.id, c.slug, host(c.address) AS address, c.expires_at, c.limit_mbps, c.hours, c.person,
                                  c.email, c.rotate_days
                           FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
                           WHERE c.id = %(i)s AND s.site_id = %(s)s AND c.state = 'active'""", {"i": str(client_id), "s": str(site_id)})
        if not c:
            raise NotFound("klient neexistuje")
        new = dict(c)
        if "expires" in data:
            new["expires_at"] = _when(data.get("expires"))
        if "limit_mbps" in data:
            new["limit_mbps"] = _limit(data.get("limit_mbps"))
        if "hours" in data:
            new["hours"] = validate_hours(data.get("hours"))
        if "email" in data:
            new["email"] = _email(data.get("email"))
        if "rotate_days" in data or "email" in data:
            new["rotate_days"] = _rotate(data.get("rotate_days", c["rotate_days"]), new["email"])
        tx.execute("""UPDATE vpn_client SET expires_at = %(e)s, limit_mbps = %(l)s, hours = %(h)s, email = %(m)s,
                             rotate_days = %(rd)s WHERE id = %(i)s""",
                   {"e": new["expires_at"], "l": new["limit_mbps"], "h": new["hours"], "m": new["email"],
                    "rd": new["rotate_days"], "i": str(client_id)})
        extra_same = all(new[k] == c[k] for k in ("expires_at", "limit_mbps", "hours"))
        if extra_same:
            # only an e-mail or key rotation – nothing changes on the gateway
            audit(tx, "vpn.client_update", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
                  before={"email": c["email"], "rotate_days": c["rotate_days"]},
                  after={"client": str(client_id), "email": new["email"], "rotate_days": new["rotate_days"]}, ip=ip)
            return {"device_id": str(d["id"])}
        pid = _plan(tx, tenant_id, d["id"], f"VPN: upravit klienta {c['person']}", {"vpn": "update", "client": str(client_id)},
                    _extra_remove(c) + _extra_lines(new), _extra_remove(new) + _extra_lines(c), user_id)
        audit(tx, "vpn.client_update", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"expires": str(c["expires_at"]) if c["expires_at"] else None, "limit": c["limit_mbps"], "hours": c["hours"],
                      "email": c["email"], "rotate_days": c["rotate_days"]},
              after={"client": str(client_id), "expires": str(new["expires_at"]) if new["expires_at"] else None,
                     "limit": new["limit_mbps"], "hours": new["hours"], "email": new["email"],
                     "rotate_days": new["rotate_days"], "plan_id": pid}, ip=ip)
    return {"plan_id": pid, "device_id": str(d["id"])}


def set_enabled(db: Database, tenant_id: Any, site_id: Any, client_id: Any, enabled: bool, user_id: Any = None,
                ip: str | None = None, reason: str = "") -> dict:
    """Disable the key (suspicion) or enable it again. The client stays, only the peer on the gateway is disabled."""
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        return _set_enabled(tx, tenant_id, site_id, d, client_id, enabled, user_id, ip, reason)


def _set_enabled(tx: Tx, tenant_id: Any, site_id: Any, d: dict, client_id: Any, enabled: bool, user_id: Any,
                 ip: str | None, reason: str) -> dict:
    c = tx.fetchone("""SELECT c.id, c.person, c.device FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
                       WHERE c.id = %(i)s AND s.site_id = %(s)s AND c.state = 'active'""", {"i": str(client_id), "s": str(site_id)})
    if not c:
        raise NotFound("klient neexistuje")
    cm = peer_comment(c["id"])
    on, off = f'/interface wireguard peers enable [find comment="{cm}"]', f'/interface wireguard peers disable [find comment="{cm}"]'
    tx.execute("UPDATE vpn_client SET disabled_at = %(x)s WHERE id = %(i)s",
               {"x": None if enabled else dt.datetime.now(dt.timezone.utc), "i": str(client_id)})
    who = c["person"] + (f" · {c['device']}" if c["device"] else "")
    pid = _plan(tx, tenant_id, d["id"], f"VPN: {'povolit' if enabled else 'vypnout'} klíč {who}" + (f" ({reason})" if reason else ""),
                {"vpn": "enable" if enabled else "disable", "client": str(client_id)},
                [on if enabled else off], [off if enabled else on], user_id)
    audit(tx, "vpn.client_enable" if enabled else "vpn.client_disable", tenant_id=tenant_id, user_id=user_id,
          target=f"site:{site_id}", after={"client": str(client_id), "reason": reason or None, "plan_id": pid}, ip=ip)
    return {"plan_id": pid, "device_id": str(d["id"])}


def clear_flag(db: Database, tenant_id: Any, site_id: Any, client_id: Any, user_id: Any = None, ip: str | None = None) -> None:
    """Suspicion checked (the admin confirmed it is fine)."""
    with tenant_scope(db, tenant_id) as tx:
        c = tx.fetchone("""SELECT c.flag_kind, c.flag_text FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
                           WHERE c.id = %(i)s AND s.site_id = %(s)s""", {"i": str(client_id), "s": str(site_id)})
        if not c:
            raise NotFound("klient neexistuje")
        tx.execute("UPDATE vpn_client SET flag_kind = NULL, flag_text = NULL, flag_at = NULL WHERE id = %(i)s", {"i": str(client_id)})
        audit(tx, "vpn.flag_clear", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"kind": c["flag_kind"], "text": c["flag_text"]}, after={"client": str(client_id)}, ip=ip)


def revoke(db: Database, tenant_id: Any, site_id: Any, client_ids: list[Any], user_id: Any = None,
           ip: str | None = None) -> dict:
    """Removing one client or all of a person's devices with one plan. The revert (when the gateway does not respond) restores them."""
    if not isinstance(client_ids, list) or not client_ids or len(client_ids) > 50:
        raise ServiceError("vyber klienty ke zrušení")
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        return _revoke(tx, tenant_id, site_id, d, client_ids, user_id, ip)


def _revoke(tx: Tx, tenant_id: Any, site_id: Any, d: dict, client_ids: list[Any], user_id: Any, ip: str | None,
            why: str = "") -> dict:
    rows = tx.fetchall(
        """SELECT c.id, c.slug, host(c.address) AS address, c.public_key, c.expires_at, c.limit_mbps, c.hours,
                  c.person, c.device, s.slug AS server_slug, s.name AS server_name
           FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
           WHERE c.id = ANY(string_to_array(%(ids)s, ',')::uuid[]) AND s.site_id = %(s)s AND c.state = 'active'""",
        {"ids": ",".join(str(x) for x in client_ids), "s": str(site_id)})
    if len(rows) != len(set(map(str, client_ids))):
        raise NotFound("klient neexistuje nebo už je zrušený")
    apply, revert = [], []
    for c in rows:
        apply += _remove_lines(c)
        revert += _peer_lines({"slug": c["server_slug"]}, c)
    tx.execute("""UPDATE vpn_client SET state = 'revoked', revoked_at = now()
                  WHERE id = ANY(string_to_array(%(ids)s, ',')::uuid[])""", {"ids": ",".join(str(c["id"]) for c in rows)})
    tx.execute("""UPDATE vpn_invite SET cancelled_at = now() WHERE replaces = ANY(string_to_array(%(ids)s, ',')::uuid[])
                  AND used_at IS NULL AND cancelled_at IS NULL""", {"ids": ",".join(str(c["id"]) for c in rows)})
    who = ", ".join(sorted({c["person"] for c in rows}))
    pid = _plan(tx, tenant_id, d["id"], f"VPN: zrušit {len(rows)} klient(y) – {who}" + (f" ({why})" if why else ""),
                {"vpn": "revoke", "clients": [str(c["id"]) for c in rows]}, apply, revert, user_id)
    audit(tx, "vpn.client_revoke", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
          after={"clients": [{"id": str(c["id"]), "person": c["person"], "device": c["device"], "server": c["server_name"]}
                             for c in rows], "reason": why or None, "plan_id": pid}, ip=ip)
    return {"plan_id": pid, "device_id": str(d["id"]), "revoked": len(rows)}


# --- one-time invitation (handing over the configuration remotely) ---------------------------------------------------

INVITE_HOURS = 24
INVITE_ATTEMPTS = 5


def _code_hash(token: str, code: str) -> str:
    import hashlib

    return hashlib.sha256(f"{token}:{code}".encode()).hexdigest()


AUTO_INVITE_HOURS = 72        # automatic key rotation: the link waits longer (the code is told by the admin)


def _invite_ctx(invite_id: Any) -> bytes:
    return f"vpn_invite:{invite_id}:code".encode()


def _new_invite(tx: Tx, box: SecretBox | None, tenant_id: Any, server: dict, person: str, device: str, expires: Any,
                limit: int | None, hours: dict | None, replaces: Any, email: str | None, rotate: int | None, user_id: Any,
                auto: bool = False) -> tuple[str, str, str, dt.datetime]:
    """Invitation in the DB (hashes of the link and the code). For automatic key rotation the code is additionally encrypted so
    the admin can see it in the UI – the code is never sent by e-mail."""
    import secrets

    from .security import token_hash

    token = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(10 ** 6):06d}"
    until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=AUTO_INVITE_HOURS if auto else INVITE_HOURS)
    r = tx.fetchone(
        """INSERT INTO vpn_invite (tenant_id, server_id, person, device, expires_at, limit_mbps, hours, replaces,
                                   token_hash, code_hash, valid_until, email, rotate_days, auto, created_by)
           VALUES (%(t)s, %(s)s, %(p)s, %(d)s, %(e)s, %(l)s, %(h)s, %(r)s, %(th)s, %(ch)s, %(v)s, %(m)s, %(rd)s, %(a)s, %(u)s)
           RETURNING id""",
        {"t": str(tenant_id), "s": str(server["id"]), "p": person, "d": device, "e": expires, "l": limit, "h": hours,
         "r": _s(replaces), "th": token_hash(token), "ch": _code_hash(token, code), "v": until, "m": email,
         "rd": rotate, "a": auto, "u": _s(user_id)})
    iid = str(r["id"])
    if auto:
        if box is None:
            raise ServiceError("chybí klíč k šifrování")
        sealed = box.seal(code.encode(), _invite_ctx(iid))
        tx.execute("UPDATE vpn_invite SET code_enc = %(e)s, code_kv = %(v)s WHERE id = %(i)s",
                   {"e": sealed.wrapped_key + sealed.ciphertext, "v": sealed.key_version, "i": iid})
    return iid, token, code, until


def invite_url(settings: Any, token: str) -> str:
    host = getattr(getattr(settings, "web", None), "checkin_host", "") or ""
    return f"https://{host}/vpn/i/{token}"


def create_invite(db: Database, settings: Any, tenant_id: Any, site_id: Any, data: Any, user_id: Any = None,
                  ip: str | None = None, box: SecretBox | None = None, smtp: Any = None) -> dict:
    """A link valid for 24 h for one opening + a verification code (the admin tells it by another channel). The key is then
    created in the employee's browser. Returns the link and the code – only now, the DB has only hashes. `mail` = send
    the link by e-mail (never the code)."""
    if not isinstance(data, dict):
        raise ServiceError("pozvánka musí být objekt")
    mail = bool(data.get("mail"))
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        server = _server(tx, site_id, data.get("server_id"))
        endpoint_host(tx, server, d["id"])          # without a connect address the link would be useless
        old = _replaced(tx, server["id"], data.get("replaces"))
        if old:
            person, device = old["person"], old["device"]
            expires, limit, hours = old["expires_at"], old["limit_mbps"], old["hours"]
            email = _email(data["email"]) if "email" in data else old["email"]
            rotate = old["rotate_days"] if email else None
        else:
            person, device = _who(data)
            expires, limit, hours = _when(data.get("expires")), _limit(data.get("limit_mbps")), validate_hours(data.get("hours"))
            email = _email(data.get("email"))
            rotate = _rotate(data.get("rotate_days"), email)
        if mail and not email:
            raise ServiceError("pro odeslání e-mailem vyplň e-mail klienta")
        if mail and not mail_targets(db, settings, box):
            raise ServiceError("není nastavený e-mailový cíl – Nastavení → Upozornění → Kam posílat (e-mail)")
        iid, token, code, until = _new_invite(tx, box, tenant_id, server, person, device, expires, limit, hours,
                                              data.get("replaces"), email, rotate, user_id)
        audit(tx, "vpn.invite_create", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"invite": iid, "server": server["name"], "person": person, "device": device, "email": email,
                     "mail": mail, "replaces": _s(data.get("replaces")), "valid_until": until.isoformat()}, ip=ip)
    url = invite_url(settings, token)
    out = {"id": iid, "url": url, "code": code, "valid_until": until, "person": person, "device": device, "email": email}
    if mail:
        err = send_invite_mail(db, settings, box, tenant_id, iid, url, user_id, ip, smtp)
        out.update({"mailed": err is None, "mail_error": err})
    return out


def mail_targets(db: Database, settings: Any, box: SecretBox | None) -> list[str]:
    """Names of the e-mail notification targets (invitations go through them)."""
    from . import notify

    return [t.name for t in notify.all_targets(db, settings, box) if t.kind == "email"]


def invite_mail(t: Any, person: str, device: str, server: str, url: str, until: dt.datetime, auto: bool) -> tuple[str, str]:
    """Subject and text of the e-mail with the link. The verification code is not in it – whoever intercepts the e-mail cannot connect alone."""
    when = until.astimezone().strftime("%d. %m. %Y %H:%M")
    lines = [t("Dobrý den,"), "",
             t(f"správce sítě pro vás připravil přístup do VPN {server}.") if not auto else
             t(f"nastal čas vyměnit klíč VPN {server} (pravidelná výměna)."),
             t(f"Otevřete tento odkaz na zařízení, kde budete VPN používat ({device}):") if device else
             t("Otevřete tento odkaz na zařízení, kde budete VPN používat:"),
             "", url, "",
             t(f"Odkaz platí do {when} a jde otevřít jen jednou."),
             t("Ověřovací kód vám správce řekne jinou cestou (třeba telefonem) – v tomto e-mailu není."),
             t("Pokud jste o přístup nežádali, e-mail ignorujte a dejte vědět správci.")]
    if auto:
        lines.insert(len(lines) - 1, t("Dosavadní klíč přestane platit, jakmile se připojíte novým."))
    return t(f"Přístup do VPN: {person}"), "\n".join(lines) + "\n"


def send_invite_mail(db: Database, settings: Any, box: SecretBox | None, tenant_id: Any, invite_id: Any, url: str,
                     user_id: Any = None, ip: str | None = None, smtp: Any = None) -> str | None:
    """Sends the link by e-mail via an e-mail notification target (the server can choose it). Returns an error or None.
    The result is recorded on the invitation and in the audit."""
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid

    from . import notify

    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("""SELECT i.person, i.device, i.email, i.valid_until, i.auto, s.name AS server, s.mail_via, s.site_id
                           FROM vpn_invite i JOIN vpn_server s ON s.id = i.server_id WHERE i.id = %(i)s""", {"i": str(invite_id)})
    if not r:
        raise NotFound("pozvánka neexistuje")
    ts = [t for t in notify.all_targets(db, settings, box) if t.kind == "email"]
    target = next((t for t in ts if t.name == r["mail_via"]), None) if r["mail_via"] else (ts[0] if ts else None)
    err = None
    if not r["email"]:
        err = "klient nemá e-mail"
    elif target is None:
        err = f"e-mailový cíl {r['mail_via']} neexistuje" if r["mail_via"] else "není nastavený e-mailový cíl"
    else:
        tr = notify._lang(settings, target)
        subj, body = invite_mail(tr, r["person"], r["device"], r["server"], url, r["valid_until"], r["auto"])
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subj, target.mail_from, r["email"]
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=target.mail_from.split("@")[-1])
        msg.set_content(body)
        try:
            (smtp or notify._smtp_send)(target, msg)
        except Exception as e:  # noqa: BLE001 – the service error is shown to the admin
            err = (str(e) if isinstance(e, RuntimeError) else f"{type(e).__name__}: {e}")[:300]
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("""UPDATE vpn_invite SET mailed_at = CASE WHEN %(e)s::text IS NULL THEN now() END, mail_error = %(e)s
                      WHERE id = %(i)s""", {"e": err, "i": str(invite_id)})
        audit(tx, "vpn.invite_mail", tenant_id=tenant_id, user_id=user_id, target=f"site:{r['site_id']}",
              after={"invite": str(invite_id), "to": r["email"], "via": getattr(target, "name", None), "error": err}, ip=ip)
    return err


def invite_code(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, invite_id: Any, user_id: Any = None,
                ip: str | None = None) -> str:
    """Verification code of automatic key rotation – the admin tells it to the client. Every display goes into the audit."""
    with tenant_scope(db, tenant_id) as tx:
        r = tx.fetchone("""SELECT i.id, i.code_enc, i.code_kv, i.person FROM vpn_invite i JOIN vpn_server s ON s.id = i.server_id
                           WHERE i.id = %(i)s AND s.site_id = %(s)s AND i.used_at IS NULL AND i.cancelled_at IS NULL
                             AND i.valid_until > now()""", {"i": str(invite_id), "s": str(site_id)})
        if not r or r["code_enc"] is None:
            raise NotFound("pozvánka neexistuje, už neplatí, nebo kód zná jen ten, kdo ji vytvořil")
        raw = bytes(r["code_enc"])
        code = box.open(SealedSecret(raw[:60], raw[60:], int(r["code_kv"] or 1)), _invite_ctx(r["id"])).decode()
        audit(tx, "vpn.invite_code_show", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"invite": str(invite_id), "person": r["person"]}, ip=ip)
    return code


def rotate_due(db: Database, settings: Any, box: SecretBox, smtp: Any = None) -> int:
    """Regular key rotation (a client option): after N days an invitation by e-mail instead of the old key. A new one at the
    earliest 7 days after the previous (an unused link is not sent every day). Returns the number sent."""
    from .db import operator_scope

    with operator_scope(db) as tx:
        due = tx.fetchall(
            """SELECT c.id, c.tenant_id, c.server_id, c.person, c.device, c.expires_at, c.limit_mbps, c.hours, c.email,
                      c.rotate_days, c.created_by, s.site_id
               FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
               WHERE c.state = 'active' AND c.rotate_days IS NOT NULL AND c.email IS NOT NULL AND c.disabled_at IS NULL
                 AND c.created_at < now() - make_interval(days => c.rotate_days)
                 AND (c.expires_at IS NULL OR c.expires_at > now() + make_interval(days => 7))
                 AND NOT EXISTS (SELECT 1 FROM vpn_client n WHERE n.replaces = c.id AND n.state = 'active')
                 AND NOT EXISTS (SELECT 1 FROM vpn_invite i WHERE i.replaces = c.id
                                 AND i.created_at > now() - make_interval(days => 7))
               LIMIT 50""")
    sent = 0
    for c in due:
        try:
            with tenant_scope(db, c["tenant_id"]) as tx:
                server = _server(tx, c["site_id"], c["server_id"])
                d = gateway_of(tx, c["site_id"])
                endpoint_host(tx, server, d["id"])
                iid, token, _code, until = _new_invite(tx, box, c["tenant_id"], server, c["person"], c["device"],
                                                       c["expires_at"], c["limit_mbps"], c["hours"], c["id"], c["email"],
                                                       c["rotate_days"], c["created_by"], auto=True)
                audit(tx, "vpn.invite_create", tenant_id=c["tenant_id"], target=f"site:{c['site_id']}",
                      after={"invite": iid, "server": server["name"], "person": c["person"], "device": c["device"],
                             "email": c["email"], "mail": True, "replaces": str(c["id"]), "auto": True,
                             "valid_until": until.isoformat()})
        except ServiceError as e:
            import logging

            logging.getLogger("mtc.vpn").warning("vpn: key exchange %s not possible: %s", c["id"], e)
            continue
        if send_invite_mail(db, settings, box, c["tenant_id"], iid, invite_url(settings, token), smtp=smtp) is None:
            sent += 1
    return sent


def cancel_invite(db: Database, tenant_id: Any, site_id: Any, invite_id: Any, user_id: Any = None, ip: str | None = None) -> None:
    with tenant_scope(db, tenant_id) as tx:
        n = tx.execute("""UPDATE vpn_invite i SET cancelled_at = now() FROM vpn_server s
                          WHERE i.id = %(i)s AND s.id = i.server_id AND s.site_id = %(s)s AND i.used_at IS NULL
                            AND i.cancelled_at IS NULL""", {"i": str(invite_id), "s": str(site_id)})
        if not n:
            raise NotFound("pozvánka neexistuje nebo už neplatí")
        audit(tx, "vpn.invite_cancel", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"invite": str(invite_id)}, ip=ip)


class InviteError(ServiceError):
    pass


def _invite_row(tx: Tx, token: str) -> dict:
    from .security import token_hash

    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", token):
        raise InviteError("odkaz neplatí")
    r = tx.fetchone("""SELECT i.*, s.site_id, s.name AS server_name, (i.valid_until < now()) AS expired
                       FROM vpn_invite i JOIN vpn_server s ON s.id = i.server_id WHERE i.token_hash = %(h)s""",
                    {"h": token_hash(token)})
    if not r or r["used_at"] or r["cancelled_at"] or r["expired"] or r["attempts"] >= INVITE_ATTEMPTS:
        raise InviteError("odkaz už neplatí – požádej správce o nový")
    return r


def invite_info(db: Database, token: str) -> dict:
    """For the invitation page: only the name and the device (nothing else without the code)."""
    from .db import operator_scope

    with operator_scope(db) as tx:
        r = _invite_row(tx, token)
    return {"person": r["person"], "device": r["device"], "valid_until": r["valid_until"]}


def claim_invite(db: Database, settings: Any, box: SecretBox, token: str, data: Any, ip: str | None = None) -> dict:
    """Employee: verification code + public key and PSK from their browser → a client, a plan for the gateway (approved by
    the invitation's author – the invitation is their consent). A wrong code is counted (5× = the link is invalidated)."""
    import hmac

    from .db import operator_scope
    from .plans import approve_plan

    if not isinstance(data, dict):
        raise InviteError("neplatný požadavek")
    with operator_scope(db) as tx:
        r = _invite_row(tx, token)
        tenant_id = r["tenant_id"]
    code = str(data.get("code") or "").strip()
    if not hmac.compare_digest(_code_hash(token, code), r["code_hash"]):
        # record the attempt and commit before raising the error (a rollback would delete it)
        with tenant_scope(db, tenant_id) as tx:
            tx.execute("UPDATE vpn_invite SET attempts = attempts + 1 WHERE id = %(i)s", {"i": str(r["id"])})
            audit(tx, "vpn.invite_bad_code", tenant_id=tenant_id, target=f"site:{r['site_id']}",
                  after={"invite": str(r["id"]), "attempt": r["attempts"] + 1}, ip=ip)
        left = INVITE_ATTEMPTS - r["attempts"] - 1
        raise InviteError(f"špatný ověřovací kód (zbývá pokusů: {left})" if left > 0 else "špatný ověřovací kód – odkaz je zneplatněn")
    pub = _key(data.get("public_key"), "veřejný klíč")
    psk = base64.b64decode(_key(data.get("psk"), "předsdílený klíč"))
    with tenant_scope(db, tenant_id) as tx:
        if not tx.execute("""UPDATE vpn_invite SET used_at = now() WHERE id = %(i)s AND used_at IS NULL
                             AND cancelled_at IS NULL""", {"i": str(r["id"])}):
            raise InviteError("odkaz už neplatí")
        d = gateway_of(tx, r["site_id"])
        server = _server(tx, r["site_id"], r["server_id"])
        if r["replaces"] and not tx.fetchone("SELECT 1 FROM vpn_client WHERE id = %(i)s AND state = 'active'", {"i": str(r["replaces"])}):
            r["replaces"] = None
        res = _create_client(tx, box, tenant_id, r["site_id"], d, server, r["person"], r["device"], pub, psk, r["expires_at"],
                             r["limit_mbps"], r["hours"], r["replaces"], r["created_by"], ip,
                             "výměna klíče" if r["auto"] else "odkazem", r["email"], r["rotate_days"])
        tx.execute("UPDATE vpn_invite SET client_id = %(c)s WHERE id = %(i)s", {"c": res["id"], "i": str(r["id"])})
        pub_server = _server_public_key(tx, d["id"], server["slug"])
    try:
        cid = approve_plan(db, settings, tenant_id, res["plan_id"], r["created_by"], ip)
        from .services import kick_for_command

        kick_for_command(db, settings, box, tenant_id, cid)
    except ServiceError:
        pass        # approved by the admin in Changes – the client connects once the plan goes through
    return {k: res[k] for k in ("address", "allowed", "dns", "endpoint", "mtu")} | {
        "server_public_key": pub_server, "name": r["person"] + (f" · {r['device']}" if r["device"] else ""), "slug": res["slug"]}


def _server_public_key(tx: Tx, device_id: Any, slug: str) -> str | None:
    from . import inventory

    for w in inventory.load(tx, device_id, ["wg"]).get("wg") or []:
        if isinstance(w, dict) and str(w.get("name")) == iface(slug):
            return w.get("public-key")
    return None


def fill_secrets(tx: Tx, box: SecretBox, script: str) -> str:
    """Substitutes PSKs for tokens (only on delivery to the gateway)."""
    def rep(m: re.Match) -> str:
        hexid = m.group(1)
        cid = f"{hexid[:8]}-{hexid[8:12]}-{hexid[12:16]}-{hexid[16:20]}-{hexid[20:]}"
        r = tx.fetchone("SELECT psk_enc, psk_kv FROM vpn_client WHERE id = %(i)s", {"i": cid})
        if not r or r["psk_enc"] is None:
            raise ValueError("PSK klienta chybí")
        raw = bytes(r["psk_enc"])
        psk = box.open(SealedSecret(raw[:60], raw[60:], int(r["psk_kv"] or 1)), _ctx(cid))
        return q(base64.b64encode(psk).decode())
    return re.sub(r'"' + PSK_RE.pattern + '"', rep, script)


def purge_old_psk(tx: Tx) -> None:
    """PSKs of removed clients are deleted after a day (until then they are needed for reverting the removal)."""
    tx.execute("""UPDATE vpn_client SET psk_enc = NULL, psk_kv = NULL
                  WHERE state = 'revoked' AND psk_enc IS NOT NULL AND revoked_at < now() - make_interval(days => 1)""")


# --- overview ------------------------------------------------------------------------------------------------

def view(tx: Tx, site_id: Any) -> dict:
    """Servers, clients and their state from the gateway (last handshake, from where, transfer)."""
    from . import inventory
    from .takeover import _zone_gateway

    purge_old_psk(tx)
    gw, d, why = _zone_gateway(tx, site_id)
    out: dict[str, Any] = {"editable": why is None, "reason": why, "gateway": None, "servers": [], "clients": []}
    if d is None:
        return out
    out["gateway"] = {"id": str(d["id"]), "name": d["identity"] or d["serial"]}
    inv = inventory.load(tx, d["id"], ["wg", "wg_peers", "cloud", "addresses"])
    out["cloud"] = cloud_view(inv)
    wg = {str(w.get("name")): w for w in inv.get("wg") or [] if isinstance(w, dict)}
    peers = {str(p.get("comment")): p for p in inv.get("wg_peers") or [] if isinstance(p, dict)}
    for s in tx.fetchall("""SELECT id, name, slug, port, pool::text AS pool, mode, endpoint, endpoint_mode, mail_via, port_test,
                                   dns, mtu, admin, svc_dns, svc_ping, on_misuse,
                                   (SELECT count(*) FROM vpn_client c WHERE c.server_id = vpn_server.id AND c.state = 'active') AS clients
                            FROM vpn_server WHERE site_id = %(s)s ORDER BY created_at""", {"s": str(site_id)}):
        w = wg.get(iface(s["slug"]))
        now_ep = s["endpoint"] if s["endpoint_mode"] != "ddns" else (out["cloud"] or {}).get("dns_name") if (out["cloud"] or {}).get("enabled") else None
        out["servers"].append({**s, "endpoint_now": now_ep, "id": str(s["id"]), "iface": iface(s["slug"]), "zone": zone(s["slug"]),
                               "on_gateway": w is not None, "public_key": (w or {}).get("public-key"),
                               "running": (w or {}).get("running") in (True, "true"),
                               "port_ok": w is None or str(w.get("listen-port")) == str(s["port"])})
    srv = {s["id"]: s for s in out["servers"]}
    for c in tx.fetchall("""SELECT c.id, c.server_id, c.person, c.device, c.slug, host(c.address) AS address, c.allowed,
                                   c.expires_at, c.state, c.created_at, c.revoked_at, c.limit_mbps, c.hours, c.replaces,
                                   c.flag_kind, c.flag_text, c.flag_at, c.disabled_at, c.email, c.rotate_days
                            FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
                            WHERE s.site_id = %(s)s AND (c.state = 'active' OR c.revoked_at > now() - make_interval(days => 30))
                            ORDER BY c.person, c.device""", {"s": str(site_id)}):
        s = srv.get(str(c["server_id"]))
        p = peers.get(peer_comment(c["id"]))
        now_allowed = ",".join(allowed_for(tx, site_id, s, c["slug"])) if s and c["state"] == "active" else c["allowed"]
        out["clients"].append({
            "id": str(c["id"]), "server_id": str(c["server_id"]), "server": s["name"] if s else "?", "person": c["person"],
            "device": c["device"], "address": c["address"], "list": client_list(s["slug"], c["slug"]) if s else None,
            "expires_at": c["expires_at"], "state": c["state"], "created_at": c["created_at"], "revoked_at": c["revoked_at"],
            "on_gateway": p is not None, "disabled": p is not None and p.get("disabled") in (True, "true"),
            "last_handshake": (p or {}).get("last-handshake"),
            "endpoint": (p or {}).get("current-endpoint-address") or None,
            "rx": (p or {}).get("rx"), "tx": (p or {}).get("tx"),
            "allowed": c["allowed"].split(",") if c["allowed"] else [],
            "outdated": c["state"] == "active" and now_allowed != c["allowed"],
            "allowed_now": now_allowed.split(",") if now_allowed else [],
            "limit_mbps": c["limit_mbps"], "hours": c["hours"], "replaces": str(c["replaces"]) if c["replaces"] else None,
            "email": c["email"], "rotate_days": c["rotate_days"],
            "rotate_at": c["created_at"] + dt.timedelta(days=c["rotate_days"]) if c["rotate_days"] and c["state"] == "active" else None,
            "flag": {"kind": c["flag_kind"], "text": c["flag_text"], "at": c["flag_at"]} if c["flag_kind"] else None,
            "disabled_by": ("controller" if c["disabled_at"] else
                            "gateway" if p is not None and p.get("disabled") in (True, "true")
                            and not (c["expires_at"] and c["expires_at"] <= dt.datetime.now(dt.timezone.utc)) else None)})
    out["invites"] = [{**r, "id": str(r["id"]), "server_id": str(r["server_id"]), "replaces": str(r["replaces"]) if r["replaces"] else None}
                      for r in tx.fetchall("""SELECT i.id, i.server_id, i.person, i.device, i.valid_until, i.attempts, i.replaces, i.created_at,
                                                     i.email, i.mailed_at, i.mail_error, i.auto, (i.code_enc IS NOT NULL) AS has_code
                                              FROM vpn_invite i JOIN vpn_server s ON s.id = i.server_id
                                              WHERE s.site_id = %(s)s AND i.used_at IS NULL AND i.cancelled_at IS NULL
                                                AND i.valid_until > now() AND i.attempts < %(a)s ORDER BY i.created_at DESC""",
                                           {"s": str(site_id), "a": INVITE_ATTEMPTS})]
    out["sessions"] = [{**r, "client_id": str(r["client_id"]), "endpoint": r["endpoint"]}
                       for r in tx.fetchall("""SELECT x.client_id, c.person, c.device, x.started_at, x.last_seen, host(x.endpoint) AS endpoint,
                                                      x.cc, x.asn, greatest(x.rx - x.rx0, 0) AS rx, greatest(x.tx - x.tx0, 0) AS tx, x.flag
                                               FROM vpn_session x JOIN vpn_client c ON c.id = x.client_id
                                               JOIN vpn_server s ON s.id = c.server_id
                                               WHERE s.site_id = %(s)s ORDER BY x.started_at DESC LIMIT 100""", {"s": str(site_id)})]
    return out


def cloud_view(inv: dict) -> dict | None:
    """Gateway IP Cloud and link addresses: a public address by the cloud that is not on the gateway = NAT in front of the
    gateway (CGNAT or the provider's router) – the port cannot be reached from outside."""
    from . import gwcfg

    c = gwcfg.cloud_of(inv)
    links = []
    for a in inv.get("addresses") or []:
        if not isinstance(a, dict) or str(a.get("disabled")) in ("true", "True"):
            continue
        try:
            ip = ipaddress.IPv4Interface(str(a.get("address"))).ip
        except ValueError:
            continue
        if ip.is_global:
            links.append({"iface": str(a.get("interface") or ""), "address": str(ip), "kind": "public"})
        elif ip in CGNAT:
            links.append({"iface": str(a.get("interface") or ""), "address": str(ip), "kind": "cgnat"})
    if c is None:
        return {"known": False, "links": links} if links else None
    pub = str(c.get("public-address") or "")
    return {"known": True, "enabled": gwcfg.cloud_on(c), "dns_name": c.get("dns-name") or None, "public": pub or None,
            "status": c.get("status") or None, "links": links,
            "behind_nat": (pub not in {x["address"] for x in links}) if pub else None}


CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
PORT_TEST_PACKETS = 3


def port_targets(server: dict, inv: dict, resolve=None) -> list[dict]:
    """Where to send test packets: the connect address (resolved), the links' public addresses, the public address by the
    cloud. A link behind CGNAT is not tested – nothing from outside reaches it."""
    import socket

    out: list[dict] = []
    seen: set[str] = set()

    def add(addr: str, label: str, kind: str, note: str = "") -> None:
        if addr in seen or len(out) >= 6:
            return
        seen.add(addr)
        out.append({"address": addr, "label": label, "kind": kind, "note": note})

    cv = cloud_view(inv) or {"links": []}
    # packets go only to gateway addresses (links, public address by IP Cloud) – the controller must not send elsewhere
    own = {x["address"] for x in cv["links"] if x["kind"] == "public"} | ({cv["public"]} if cv.get("public") else set())
    host = server["endpoint"] if server.get("endpoint_mode") != "ddns" else (cv.get("dns_name") if cv.get("enabled") else None)
    if host:
        try:
            ips = [host] if _is_ipv4(host) else sorted({i[4][0] for i in (resolve or socket.getaddrinfo)(
                host, server["port"], socket.AF_INET, socket.SOCK_DGRAM)})
        except OSError:
            ips = []
            out.append({"address": None, "label": host, "kind": "endpoint", "note": "jméno nejde přeložit (DNS)"})
        for ip in ips:
            if ip in own:
                add(ip, host, "endpoint")
            elif ip not in seen:
                seen.add(ip)
                out.append({"address": ip, "label": host, "kind": "elsewhere",
                            "note": "adresa není na bráně ani podle IP Cloud – jméno ukazuje jinam, nebo je brána za "
                                    "routerem poskytovatele (controller sem nic neposílá)"})
    for ln in cv["links"]:
        if ln["kind"] == "cgnat":
            if ln["address"] not in seen:
                seen.add(ln["address"])
                out.append({"address": ln["address"], "label": ln["iface"], "kind": "cgnat",
                            "note": "adresa za NAT poskytovatele (CGNAT) – zvenku se na ni nedostaneš"})
        else:
            add(ln["address"], ln["iface"], "link")
    if cv.get("public") and cv.get("behind_nat"):
        add(cv["public"], "IP Cloud", "cloud", "veřejná adresa před bránou – jde jen přes přesměrování portu u poskytovatele")
    return out


def _rule_packets(api: Any, comment: str) -> int | None:
    rows = api.get("/ip/firewall/filter", comment=comment)
    rows = rows if isinstance(rows, list) else [rows]
    for r in rows:
        if isinstance(r, dict) and str(r.get("comment")) == comment:
            try:
                return int(r.get("packets") or 0)
            except (TypeError, ValueError):
                return None
    return None


def _source_for(addr: str, port: int) -> str | None:
    """Where the controller would send a packet from (without sending) – to recognize "the controller is in the same network"."""
    import socket

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.connect((addr, port))
            return so.getsockname()[0]
    except OSError:
        return None


def port_test(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, server_id: Any, user_id: Any = None,
              ip: str | None = None, send=None, sleep=None, resolve=None, api=None) -> dict:
    """Port test from outside (only on the button): the controller sends 3 UDP packets to the server port at each address
    and by the counter of the rule "mtc-fw: wireguard wg-…" on the gateway it recognizes how many arrived."""
    import socket
    import time

    from . import gwcfg, inventory
    from .services import device_api

    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        server = _server(tx, site_id, server_id)
        last = tx.fetchone("SELECT port_test FROM vpn_server WHERE id = %(i)s", {"i": str(server_id)})["port_test"] or {}
        if last.get("at") and dt.datetime.fromisoformat(last["at"]) > dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=20):
            raise ServiceError("test portu právě proběhl – zkus to za chvíli")
        inv = inventory.load(tx, d["id"], ["cloud", "addresses"])
        nets = _site_nets(tx, site_id) + [ipaddress.IPv4Network(server["pool"])]
        dev = tx.fetchone("""SELECT id, identity, serial, host(tunnel_ip) AS tunnel_ip, api_cert_fingerprint AS fp
                             FROM device WHERE id = %(d)s""", {"d": str(d["id"])})
        targets = port_targets(server, inv, resolve)
        if api is None:
            api = device_api(tx, box, dev, timeout=10.0)
        audit(tx, "vpn.port_test", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"server": server["name"], "port": server["port"],
                     "targets": [t["address"] for t in targets if t["kind"] not in ("cgnat", "elsewhere") and t["address"]]}, ip=ip)
    comment = f"{gwcfg.FW_PREFIX}wireguard {iface(server['slug'])}"
    sleep = sleep or time.sleep
    same_net = False
    try:
        before = _rule_packets(api, comment)
        if before is None:
            raise ServiceError("na bráně chybí pravidlo vstupu pro tento server – nasaď server (Změny)")
        so = None
        if send is None:
            so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send = lambda a, p: so.sendto(b"mtc-port-test", (a, p))  # noqa: E731
        try:
            for t in targets:
                if t["kind"] in ("cgnat", "elsewhere") or not t["address"]:
                    t["arrived"] = None
                    continue
                src = _source_for(t["address"], server["port"])
                if src and any(ipaddress.IPv4Address(src) in n for n in nets):
                    same_net = True
                for _ in range(PORT_TEST_PACKETS):
                    send(t["address"], int(server["port"]))
                sleep(1.5)
                now = _rule_packets(api, comment)
                t["arrived"] = max(0, min(PORT_TEST_PACKETS, (now or 0) - before))
                t["extra"] = max(0, (now or 0) - before - PORT_TEST_PACKETS)
                before = now or before
        finally:
            if so is not None:
                so.close()
    finally:
        close = getattr(api, "close", None)
        if close:
            close()
    res = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "port": server["port"], "sent": PORT_TEST_PACKETS,
           "same_net": same_net, "results": targets}
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("UPDATE vpn_server SET port_test = %(r)s WHERE id = %(i)s", {"r": res, "i": str(server_id)})
    return res


def cloud_off(db: Database, tenant_id: Any, site_id: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Disable IP Cloud (DDNS) on the gateway – only manually and only when no server uses it."""
    from . import gwcfg, inventory

    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        if tx.fetchone("SELECT 1 FROM vpn_server WHERE site_id = %(s)s AND endpoint_mode = 'ddns'", {"s": str(site_id)}):
            raise ServiceError("IP Cloud používá server jako adresu pro připojení – nejdřív u něj zvol jméno nebo IP adresu")
        if not gwcfg.cloud_on(gwcfg.cloud_of(inventory.load(tx, d["id"], ["cloud"]))):
            raise ServiceError("IP Cloud na bráně není zapnutý")
        pid = _plan(tx, tenant_id, d["id"], "VPN: vypnout IP Cloud (DDNS) na bráně", {"vpn": "cloud_off"},
                    ["/ip cloud set ddns-enabled=no"], ["/ip cloud set ddns-enabled=yes"], user_id)
        audit(tx, "vpn.cloud_off", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}", after={"plan_id": pid}, ip=ip)
    return {"plan_id": pid, "device_id": str(d["id"])}


# --- Traffic → VPN: connection history and export ----------------------------------------------------------------

HISTORY_MAX_DAYS = 92


def _range(since: Any, until: Any) -> tuple[dt.datetime, dt.datetime]:
    """Period from–to (dates YYYY-MM-DD, to inclusive); default the last 30 days."""
    today = dt.datetime.now(dt.timezone.utc).date()
    try:
        b = dt.date.fromisoformat(str(until)[:10]) if until else today
        a = dt.date.fromisoformat(str(since)[:10]) if since else b - dt.timedelta(days=30)
    except ValueError:
        raise ServiceError("období: data RRRR-MM-DD") from None
    if a > b:
        raise ServiceError("období: od musí být před do")
    if (b - a).days > HISTORY_MAX_DAYS:
        raise ServiceError(f"období: nejvýš {HISTORY_MAX_DAYS} dní (historie se drží 90 dní)")
    return (dt.datetime.combine(a, dt.time.min, dt.timezone.utc),
            dt.datetime.combine(b + dt.timedelta(days=1), dt.time.min, dt.timezone.utc))


def history(tx: Tx, site_id: Any, since: Any = None, until: Any = None, server_id: Any = None, client_id: Any = None,
            limit: int = 2000) -> dict:
    """VPN client connections in the period (with a server / client filter) and lists for the filters."""
    a, b = _range(since, until)
    p = {"s": str(site_id), "a": a, "b": b, "srv": _s(server_id), "c": _s(client_id), "l": int(limit)}
    rows = tx.fetchall(
        """SELECT x.client_id, c.person, c.device, s.name AS server, x.started_at, x.last_seen, host(x.endpoint) AS endpoint,
                  x.cc, x.asn, greatest(x.rx - x.rx0, 0) AS rx, greatest(x.tx - x.tx0, 0) AS tx, x.flag
           FROM vpn_session x JOIN vpn_client c ON c.id = x.client_id JOIN vpn_server s ON s.id = c.server_id
           WHERE s.site_id = %(s)s AND x.started_at < %(b)s AND x.last_seen >= %(a)s
             AND (%(srv)s::uuid IS NULL OR s.id = %(srv)s::uuid) AND (%(c)s::uuid IS NULL OR c.id = %(c)s::uuid)
           ORDER BY x.started_at DESC LIMIT %(l)s""", p)
    clients = tx.fetchall(
        """SELECT c.id, c.person, c.device, c.state, s.name AS server FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
           WHERE s.site_id = %(s)s AND (c.state = 'active' OR c.revoked_at > now() - make_interval(days => 92))
           ORDER BY c.person, c.device""", p)
    servers = tx.fetchall("SELECT id, name FROM vpn_server WHERE site_id = %(s)s ORDER BY created_at", p)
    return {"from": a.date().isoformat(), "to": (b - dt.timedelta(days=1)).date().isoformat(),
            "sessions": [{**r, "client_id": str(r["client_id"])} for r in rows],
            "clients": [{**r, "id": str(r["id"])} for r in clients], "servers": [{**r, "id": str(r["id"])} for r in servers]}


def audit_rows(tx: Tx, site_id: Any, since: Any = None, until: Any = None, client_id: Any = None, limit: int = 5000) -> list[dict]:
    """Audit of the site's VPN changes in the period (who added, changed, removed a client, sent a link, showed a code…)."""
    a, b = _range(since, until)
    return tx.fetchall(
        """SELECT x.at, u.email AS user, x.action, x.after, host(x.source_ip) AS ip
           FROM audit_log x LEFT JOIN app_user u ON u.id = x.user_id
           WHERE x.target = %(t)s AND x.action LIKE 'vpn.%%' AND x.at >= %(a)s AND x.at < %(b)s
             AND (%(c)s::text IS NULL OR x.after::text LIKE '%%' || %(c)s || '%%')
           ORDER BY x.id DESC LIMIT %(l)s""",
        {"t": f"site:{site_id}", "a": a, "b": b, "c": _s(client_id), "l": int(limit)})


def export(db: Database, tenant_id: Any, site_id: Any, data: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Data for CSV (connection history, audit or both). The export contains location data – it is recorded in the audit."""
    if not isinstance(data, dict):
        raise ServiceError("export musí být objekt")
    kind = data.get("kind") or "both"
    if kind not in ("sessions", "audit", "both"):
        raise ServiceError("export: sessions, audit nebo both")
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        out: dict[str, Any] = {"kind": kind}
        if kind in ("sessions", "both"):
            out["sessions"] = history(tx, site_id, data.get("from"), data.get("to"), data.get("server_id"),
                                      data.get("client_id"), limit=50000)["sessions"]
        if kind in ("audit", "both"):
            out["audit"] = audit_rows(tx, site_id, data.get("from"), data.get("to"), data.get("client_id"))
        a, b = _range(data.get("from"), data.get("to"))
        audit(tx, "vpn.export", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"kind": kind, "from": a.date().isoformat(), "to": (b - dt.timedelta(days=1)).date().isoformat(),
                     "server": _s(data.get("server_id")), "client": _s(data.get("client_id")),
                     "rows": len(out.get("sessions") or []) + len(out.get("audit") or [])}, ip=ip)
    return out
