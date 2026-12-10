"""VPN pro klienty – WireGuard na řízené bráně lokality (maketa 44).

- Server = rozhraní `wg-<slug>` s vlastním portem a poolem adres; jeho jméno je zóna firewallu `VPN-<SLUG>`
  (seznam rozhraní). Rozhraní, adresu, zónu, pravidlo vstupu a úpravu MSS spravuje sladění brány (gwcfg).
- Klient = peer s veřejným klíčem, PSK a pevnou adresou /32; automaticky je v seznamech adres
  `wg-<server>-<klient>` a `wg-<server>` – v matici zón jde pravidlo pro jednoho klienta i celý server.
- Soukromý klíč klienta vzniká v prohlížeči a controller ho nikdy nemá. PSK je v DB jen zašifrovaný
  (SecretBox, kontext vázaný na klienta) a do skriptu se dosadí až při doručení na bránu (token).
- Klient má v konfiguraci přesně sítě, kam smí (podle matice zón). Když se pravidla nebo sítě změní, je
  konfigurace „zastaralá“ – nová konfigurace = nový klíč (controller soukromý klíč nemá).
- Platnost: brána klienta k datu vypne sama (plánovač), i bez controlleru.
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
    """Řízená brána lokality (VPN jde jen tam, kde controller spravuje firewall)."""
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
    mode = data.get("mode") or "split"
    if mode not in ("split", "full"):
        raise ServiceError("co jde přes VPN: split nebo full")
    endpoint = str(data.get("endpoint") or "").strip()
    if not endpoint or not (HOST_RE.fullmatch(endpoint)):
        raise ServiceError("adresa pro připojení: jméno (DDNS) nebo veřejná IPv4 brány")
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
    return {"name": name, "slug": slug, "port": port, "pool": str(pool), "mode": mode, "endpoint": endpoint,
            "dns": dns, "mtu": mtu, "admin": bool(data.get("admin"))}


def pool_gateway(pool: str) -> str:
    """Adresa brány v poolu (první použitelná) s prefixem – rozhraní wg-…"""
    n = ipaddress.IPv4Network(pool)
    return f"{n.network_address + 1}/{n.prefixlen}"


def model_servers(tx: Tx, site_id: Any) -> list[dict]:
    """Servery pro model brány (gwcfg): zóna, rozhraní, port, adresa, MTU, správa."""
    return [{"name": r["name"], "slug": r["slug"], "zone": zone(r["slug"]), "iface": iface(r["slug"]), "port": r["port"],
             "address": pool_gateway(r["pool"]), "pool": r["pool"], "mtu": r["mtu"], "admin": r["admin"]}
            for r in tx.fetchall("""SELECT name, slug, port, pool::text AS pool, mtu, admin FROM vpn_server
                                    WHERE site_id = %(s)s ORDER BY created_at""", {"s": str(site_id)})]


def save_server(db: Database, tenant_id: Any, site_id: Any, data: Any, server_id: Any = None, user_id: Any = None,
                ip: str | None = None) -> dict:
    """Nový nebo upravený server. Nasazení (sladění brány) spouští volající."""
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
                              endpoint = %(endpoint)s, dns = %(dns)s, mtu = %(mtu)s, admin = %(admin)s
                          WHERE id = %(i)s""", {**v, "i": str(server_id)})
            sid = str(server_id)
        else:
            sid = str(tx.fetchone(
                """INSERT INTO vpn_server (tenant_id, site_id, name, slug, port, pool, mode, endpoint, dns, mtu, admin, created_by)
                   VALUES (%(t)s, %(s)s, %(name)s, %(slug)s, %(port)s, %(pool)s, %(mode)s, %(endpoint)s, %(dns)s, %(mtu)s,
                           %(admin)s, %(u)s) RETURNING id""",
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


# --- kam smí klient (sítě do konfigurace) ------------------------------------------------------------------

def allowed_for(tx: Tx, site_id: Any, server: dict, client_slug: str) -> list[str]:
    """Sítě, kam klient smí podle matice zón (výchozí stav + úpravy + výjimky pro klienta / server)."""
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
    s = tx.fetchone("""SELECT id, name, slug, port, pool::text AS pool, mode, endpoint, dns, mtu FROM vpn_server
                       WHERE id = %(i)s AND site_id = %(s)s""", {"i": str(server_id), "s": str(site_id)})
    if not s:
        raise NotFound("server neexistuje")
    return s


def _free_address(tx: Tx, server: dict) -> str:
    used = {str(r["a"]) for r in tx.fetchall("""SELECT host(address) AS a FROM vpn_client
                                                 WHERE server_id = %(i)s AND state = 'active'""", {"i": str(server["id"])})}
    net = ipaddress.IPv4Network(server["pool"])
    gw = net.network_address + 1
    for h in net.hosts():
        if h != gw and str(h) not in used:
            return str(h)
    raise ServiceError(f"pool {net} je plný")


def _peer_lines(server: dict, c: dict) -> list[str]:
    cm = peer_comment(c["id"])
    hexid = str(c["id"]).replace("-", "")
    a = str(c["address"]).split("/")[0]
    L = [f'/interface wireguard peers add interface={q(iface(server["slug"]))} public-key={q(c["public_key"])} '
         f'preshared-key="{PSK_TOKEN.format(hexid)}" allowed-address={a}/32 comment="{cm}"',
         f'/ip firewall address-list add list={q(client_list(server["slug"], c["slug"]))} address={a} comment="{cm}"',
         f'/ip firewall address-list add list={q(iface(server["slug"]))} address={a} comment="{cm}"']
    if c.get("expires_at"):
        when = c["expires_at"].astimezone(dt.timezone.utc) if isinstance(c["expires_at"], dt.datetime) else c["expires_at"]
        ev = (f'/interface wireguard peers disable [find comment="{cm}"]; '
              f':log warning "mtc-vpn: klient {c["slug"]} - platnost vyprsela"')
        L.append(f'/system scheduler add name="mtc-vpn-{hexid[:12]}" start-date={when:%Y-%m-%d} start-time={when:%H:%M:%S} '
                 f'interval=0 comment="{cm}" on-event={q(ev)}')
    return L


def _remove_lines(c: dict) -> list[str]:
    cm = peer_comment(c["id"])
    return [f'/interface wireguard peers remove [find comment="{cm}"]',
            f'/ip firewall address-list remove [find comment="{cm}"]',
            f'/system scheduler remove [find comment="{cm}"]']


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


def add_client(db: Database, box: SecretBox, tenant_id: Any, site_id: Any, server_id: Any, data: Any,
               user_id: Any = None, ip: str | None = None) -> dict:
    """Nový klient: veřejný klíč a PSK z prohlížeče, adresa z poolu, plán na bránu (s pojistkou)."""
    if not isinstance(data, dict):
        raise ServiceError("klient musí být objekt")
    person = str(data.get("person") or "").strip()
    device = str(data.get("device") or "").strip()
    if not PERSON_RE.fullmatch(person) or (device and not NAME_RE.fullmatch(device)):
        raise ServiceError("jméno: 1–60 znaků, zařízení nejvýš 40, bez uvozovek")
    pub = _key(data.get("public_key"), "veřejný klíč")
    psk = base64.b64decode(_key(data.get("psk"), "předsdílený klíč"))
    expires = _when(data.get("expires"))
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        server = _server(tx, site_id, server_id)
        if tx.fetchone("SELECT 1 FROM vpn_client WHERE public_key = %(k)s AND state = 'active'", {"k": pub}):
            raise ServiceError("tento klíč už má jiný klient")
        base = slugify(f"{person}-{device}" if device else person, 36) or "klient"
        slug, n = base, 2
        while tx.fetchone("SELECT 1 FROM vpn_client WHERE server_id = %(i)s AND slug = %(g)s", {"i": str(server_id), "g": slug}):
            slug, n = f"{base[:36]}-{n}", n + 1
        addr = _free_address(tx, server)
        allowed = allowed_for(tx, site_id, server, slug)
        c = tx.fetchone(
            """INSERT INTO vpn_client (tenant_id, server_id, person, device, slug, address, public_key, allowed, expires_at, created_by)
               VALUES (%(t)s, %(s)s, %(p)s, %(dv)s, %(g)s, %(a)s, %(k)s, %(al)s, %(e)s, %(u)s)
               RETURNING id, slug, host(address) AS address, public_key, expires_at""",
            {"t": str(tenant_id), "s": str(server_id), "p": person, "dv": device, "g": slug, "a": addr + "/32",
             "k": pub, "al": ",".join(allowed), "e": expires, "u": _s(user_id)})
        sealed = box.seal(psk, _ctx(c["id"]))
        tx.execute("UPDATE vpn_client SET psk_enc = %(e)s, psk_kv = %(v)s WHERE id = %(i)s",
                   {"e": sealed.wrapped_key + sealed.ciphertext, "v": sealed.key_version, "i": str(c["id"])})
        pid = _plan(tx, tenant_id, d["id"], f"VPN {server['name']}: nový klient {person}" + (f" · {device}" if device else ""),
                    {"vpn": "add", "client": str(c["id"])}, _peer_lines(server, c), _remove_lines(c), user_id)
        audit(tx, "vpn.client_add", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"client": str(c["id"]), "server": server["name"], "person": person, "device": device,
                     "address": addr, "expires": expires.isoformat() if expires else None, "plan_id": pid}, ip=ip)
    return {"id": str(c["id"]), "slug": slug, "address": addr, "allowed": allowed, "plan_id": pid,
            "device_id": str(d["id"]), "dns": server["dns"] or pool_gateway(server["pool"]).split("/")[0],
            "endpoint": f"{server['endpoint']}:{server['port']}", "mtu": server["mtu"]}


def revoke(db: Database, tenant_id: Any, site_id: Any, client_ids: list[Any], user_id: Any = None,
           ip: str | None = None) -> dict:
    """Zrušení jednoho klienta nebo všech zařízení člověka jedním plánem. Návrat (když se brána neozve) je vrátí."""
    if not isinstance(client_ids, list) or not client_ids or len(client_ids) > 50:
        raise ServiceError("vyber klienty ke zrušení")
    with tenant_scope(db, tenant_id) as tx:
        d = gateway_of(tx, site_id)
        rows = tx.fetchall(
            """SELECT c.id, c.slug, host(c.address) AS address, c.public_key, c.expires_at, c.person, c.device,
                      s.slug AS server_slug, s.name AS server_name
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
        who = ", ".join(sorted({c["person"] for c in rows}))
        pid = _plan(tx, tenant_id, d["id"], f"VPN: zrušit {len(rows)} klient(y) – {who}",
                    {"vpn": "revoke", "clients": [str(c["id"]) for c in rows]}, apply, revert, user_id)
        audit(tx, "vpn.client_revoke", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              after={"clients": [{"id": str(c["id"]), "person": c["person"], "device": c["device"], "server": c["server_name"]}
                                 for c in rows], "plan_id": pid}, ip=ip)
    return {"plan_id": pid, "device_id": str(d["id"]), "revoked": len(rows)}


def fill_secrets(tx: Tx, box: SecretBox, script: str) -> str:
    """Dosadí PSK za tokeny (jen při doručení na bránu)."""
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
    """PSK zrušených klientů se po dni smaže (do té doby je potřeba pro návrat zrušení)."""
    tx.execute("""UPDATE vpn_client SET psk_enc = NULL, psk_kv = NULL
                  WHERE state = 'revoked' AND psk_enc IS NOT NULL AND revoked_at < now() - make_interval(days => 1)""")


# --- přehled ------------------------------------------------------------------------------------------------

def view(tx: Tx, site_id: Any) -> dict:
    """Servery, klienti a jejich stav z brány (poslední handshake, odkud, přenos)."""
    from . import inventory
    from .takeover import _zone_gateway

    purge_old_psk(tx)
    gw, d, why = _zone_gateway(tx, site_id)
    out: dict[str, Any] = {"editable": why is None, "reason": why, "gateway": None, "servers": [], "clients": []}
    if d is None:
        return out
    out["gateway"] = {"id": str(d["id"]), "name": d["identity"] or d["serial"]}
    inv = inventory.load(tx, d["id"], ["wg", "wg_peers"])
    wg = {str(w.get("name")): w for w in inv.get("wg") or [] if isinstance(w, dict)}
    peers = {str(p.get("comment")): p for p in inv.get("wg_peers") or [] if isinstance(p, dict)}
    for s in tx.fetchall("""SELECT id, name, slug, port, pool::text AS pool, mode, endpoint, dns, mtu, admin,
                                   (SELECT count(*) FROM vpn_client c WHERE c.server_id = vpn_server.id AND c.state = 'active') AS clients
                            FROM vpn_server WHERE site_id = %(s)s ORDER BY created_at""", {"s": str(site_id)}):
        w = wg.get(iface(s["slug"]))
        out["servers"].append({**s, "id": str(s["id"]), "iface": iface(s["slug"]), "zone": zone(s["slug"]),
                               "on_gateway": w is not None, "public_key": (w or {}).get("public-key"),
                               "running": (w or {}).get("running") in (True, "true"),
                               "port_ok": w is None or str(w.get("listen-port")) == str(s["port"])})
    srv = {s["id"]: s for s in out["servers"]}
    for c in tx.fetchall("""SELECT c.id, c.server_id, c.person, c.device, c.slug, host(c.address) AS address, c.allowed,
                                   c.expires_at, c.state, c.created_at, c.revoked_at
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
            "allowed_now": now_allowed.split(",") if now_allowed else []})
    return out
