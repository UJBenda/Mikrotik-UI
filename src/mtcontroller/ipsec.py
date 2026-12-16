"""IPsec tunnels to third-party peers (mockup 49) – one section for all tunnels of the site's managed gateway.

- Tunnel = IKE profile + ESP proposal + peer + identity + one policy per network pair, all named `mtc-ipsec-<slug>`
  (comment `mtc-ipsec <slug>`). IKEv2 or IKEv1 (main / aggressive), PSK, certificates or PSK + XAuth.
- The peer comment carries a fingerprint of the whole tunnel configuration; when it differs, the tunnel objects are
  removed and created again (the revert of such a change only removes the new objects – the tunnel waits for the next
  reconcile; management of the gateway goes through the controller tunnel, which an IPsec policy may not touch).
- The PSK and the XAuth password are in the DB only encrypted (SecretBox, context bound to the tunnel); the plan holds a
  token and the secret is substituted only on delivery to the gateway (`fill_secrets`).
- Certificates: the site CA `mtc-ipsec-ca` and the tunnel certificate `mtc-ipsec-<slug>-g<N>` are created on the
  gateway – private keys never leave it. The peer CA (public PEM) is stored in the DB and imported as trusted.
  A new certificate = a new generation N (renewal button).
- Address lists `ipsec-<slug>-local` / `-remote` / `-peer`; NAT exemption before masquerade (a translated pair first
  gets netmap), forward accept of the pair traffic before FastTrack, input of IKE (UDP 500/4500) and ESP only from the
  peer address, MSS clamp (optional).
- Weak algorithms (DES, 3DES, MD5, SHA-1, MODP768/1024, Blowfish) and the aggressive mode only with an explicit
  `allow_weak` – the tunnel then gets a warning.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
import secrets
import string
from typing import Any

from .db import Database, Tx, tenant_scope
from .routeros import q, q_source
from .security import SealedSecret, SecretBox
from .services import NotFound, ServiceError, _s, audit

COMMENT = "mtc-ipsec"
FW_PREFIX = "mtc-fw: "
NAME_RE = re.compile(r"^[^\x00-\x1f\"\\$?]{1,40}$")
SLUG_RE = re.compile(r"^[a-z][a-z0-9]{0,9}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
EMAIL_RE = re.compile(r"^[^@\s\"<>,;()\\$?]{1,64}@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
MAX_TUNNELS = 32
MAX_PAIRS = 32
CA = "mtc-ipsec-ca"
TOKEN_RE = re.compile(r'"__MTC_IPSEC_(PSK|XAUTH)_([0-9a-f]{32})__"')
ALIAS_BLOCK = ipaddress.IPv4Network("10.99.0.0/16")

EXCHANGES = ("ike2", "main", "aggressive")
AUTHS = ("psk", "cert", "psk_xauth")
ID_TYPES = ("auto", "address", "fqdn", "email")
LEVELS = ("unique", "require", "use")
# exactly what RouterOS v7 offers (CLI reference /ip/ipsec/profile and /proposal)
P1_ENC = ("aes-256", "aes-192", "aes-128", "3des", "des")
P1_HASH = ("sha512", "sha384", "sha256", "sha1", "md5")
P1_PRF = ("auto", "sha512", "sha384", "sha256", "sha1")
P1_DH = ("ecp521", "ecp384", "ecp256", "x25519", "modp6144", "modp4096", "modp3072", "modp2048", "modp1536",
         "modp1024", "modp768")
P2_ENC = ("aes-256-gcm", "aes-192-gcm", "aes-128-gcm", "chacha20poly1305", "aes-256-cbc", "aes-192-cbc", "aes-128-cbc",
          "aes-256-ctr", "aes-192-ctr", "aes-128-ctr", "camellia-256", "camellia-192", "camellia-128", "twofish",
          "blowfish", "3des", "des")
P2_AUTH = ("sha512", "sha256", "sha1", "md5")
PFS = ("none", "ecp521", "ecp384", "ecp256", "modp6144", "modp4096", "modp3072", "modp2048", "modp1536", "modp1024",
       "modp768")
AEAD = {"aes-256-gcm", "aes-192-gcm", "aes-128-gcm", "chacha20poly1305"}
WEAK = {"3des", "des", "md5", "sha1", "modp768", "modp1024", "blowfish"}

# presets only fill in the fields – vendor defaults, the peer may have them configured differently
PRESETS: dict[str, dict] = {
    "modern": {"exchange": "ike2",
               "p1": {"enc": ["aes-256"], "hash": "sha256", "prf": "auto", "dh": ["ecp256", "x25519"],
                      "lifetime_s": 86400, "dpd_s": 30, "dpd_fail": 5, "natt": True},
               "p2": {"enc": ["aes-256-gcm", "aes-128-gcm"], "auth": [], "pfs": "ecp256", "lifetime_s": 28800,
                      "level": "unique"}},
    "compatible": {"exchange": "ike2",
                   "p1": {"enc": ["aes-256", "aes-128"], "hash": "sha256", "prf": "auto", "dh": ["modp2048", "ecp256"],
                          "lifetime_s": 86400, "dpd_s": 30, "dpd_fail": 5, "natt": True},
                   "p2": {"enc": ["aes-256-cbc", "aes-128-cbc", "aes-256-gcm"], "auth": ["sha256"], "pfs": "modp2048",
                          "lifetime_s": 3600, "level": "unique"}},
    "azure": {"exchange": "ike2",
              "p1": {"enc": ["aes-256"], "hash": "sha256", "prf": "auto", "dh": ["modp2048"],
                     "lifetime_s": 28800, "dpd_s": 30, "dpd_fail": 5, "natt": True},
              "p2": {"enc": ["aes-256-gcm", "aes-256-cbc"], "auth": ["sha256"], "pfs": "none", "lifetime_s": 27000,
                     "level": "unique"}},
    "aws": {"exchange": "ike2",
            "p1": {"enc": ["aes-256", "aes-128"], "hash": "sha256", "prf": "auto", "dh": ["modp2048"],
                   "lifetime_s": 28800, "dpd_s": 10, "dpd_fail": 3, "natt": True},
            "p2": {"enc": ["aes-256-gcm", "aes-256-cbc", "aes-128-cbc"], "auth": ["sha256"], "pfs": "modp2048",
                   "lifetime_s": 3600, "level": "unique"}},
    "fortigate": {"exchange": "ike2",
                  "p1": {"enc": ["aes-256", "aes-128"], "hash": "sha256", "prf": "auto", "dh": ["modp2048", "modp1536"],
                         "lifetime_s": 86400, "dpd_s": 20, "dpd_fail": 3, "natt": True},
                  "p2": {"enc": ["aes-256-cbc", "aes-128-cbc"], "auth": ["sha256"], "pfs": "modp2048",
                         "lifetime_s": 43200, "level": "unique"}},
    "cisco_asa": {"exchange": "main",
                  "p1": {"enc": ["aes-256"], "hash": "sha256", "prf": "auto", "dh": ["modp2048"],
                         "lifetime_s": 86400, "dpd_s": 10, "dpd_fail": 5, "natt": True},
                  "p2": {"enc": ["aes-256-cbc"], "auth": ["sha256"], "pfs": "none", "lifetime_s": 28800,
                         "level": "unique"}},
}
DEFAULT_PRESET = "modern"


def name(slug: str) -> str:
    return f"mtc-ipsec-{slug}"


def local_list(slug: str) -> str:
    return f"ipsec-{slug}-local"


def remote_list(slug: str) -> str:
    return f"ipsec-{slug}-remote"


def peer_list(slug: str) -> str:
    return f"ipsec-{slug}-peer"


def cert_name(slug: str, gen: int) -> str:
    return f"mtc-ipsec-{slug}-g{int(gen)}"


def peer_ca_name(slug: str, pem: str) -> str:
    return f"mtc-ipsec-{slug}-ca-{hashlib.sha256(pem.encode()).hexdigest()[:8]}"


def _token(kind: str, tunnel_id: Any) -> str:
    return f"__MTC_IPSEC_{kind}_{str(tunnel_id).replace('-', '')}__"


def _ctx(tunnel_id: Any, kind: str) -> bytes:
    return f"ipsec_tunnel:{tunnel_id}:{kind}".encode()


def _ros_time(sec: int) -> str:
    """Seconds → RouterOS time (`1d`, `7h30m`, `45s`)."""
    out, sec = "", int(sec)
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if sec >= n:
            out += f"{sec // n}{unit}"
            sec %= n
    return out or "0s"


# --- validation ------------------------------------------------------------------------------------------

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


def _pick(v: Any, allowed: tuple[str, ...], what: str, many: bool = True, empty: bool = False) -> Any:
    if not many:
        s = str(v or "")
        if s not in allowed:
            raise ServiceError(f"{what}: jedna z {', '.join(allowed)}")
        return s
    if not isinstance(v, list):
        raise ServiceError(f"{what}: seznam voleb")
    out = []
    for x in v:
        if str(x) not in allowed:
            raise ServiceError(f"{what}: {x} RouterOS nezná")
        if str(x) not in out:
            out.append(str(x))
    if not out and not empty:
        raise ServiceError(f"{what}: vyber aspoň jednu volbu")
    return sorted(out, key=allowed.index)


def _net(v: Any, what: str) -> ipaddress.IPv4Network:
    try:
        n = ipaddress.IPv4Network(str(v or "").strip(), strict=True)
    except ValueError:
        raise ServiceError(f"{what}: síť IPv4 s maskou, třeba 172.16.5.0/24") from None
    if n.prefixlen < 8:
        raise ServiceError(f"{what}: síť {n} je příliš velká (nejvýš /8)")
    return n


def _ident(t: Any, v: Any, what: str) -> tuple[str, str]:
    t = str(t or "auto")
    if t not in ID_TYPES:
        raise ServiceError(f"{what}: adresa, jméno (FQDN), e-mail, nebo automaticky")
    s = str(v or "").strip().lower()
    if t == "address":
        try:
            s = str(ipaddress.IPv4Address(s))
        except ValueError:
            raise ServiceError(f"{what}: IPv4 adresa") from None
    elif t == "fqdn":
        if not HOST_RE.fullmatch(s):
            raise ServiceError(f"{what}: jméno (FQDN), třeba vpn.firma.cz")
    elif t == "email":
        if not EMAIL_RE.fullmatch(s):
            raise ServiceError(f"{what}: e-mailová adresa")
    else:
        s = ""
    return t, s


def ros_id(t: str, v: str) -> str:
    """Identity in the RouterOS form (my-id / remote-id)."""
    return {"address": f"address:{v}", "fqdn": f"fqdn:{v}", "email": f"user-fqdn:{v}"}.get(t, "auto")


def _p1(v: Any) -> dict:
    if not isinstance(v, dict):
        raise ServiceError("fáze 1: chybí nastavení")
    dpd = _int(v.get("dpd_s"), 0, 3600, "fáze 1: DPD každých (s, 0 = vypnuto)", 30)
    return {"enc": _pick(v.get("enc"), P1_ENC, "fáze 1: šifrování"),
            "hash": _pick(v.get("hash") or "sha256", P1_HASH, "fáze 1: hash", many=False),
            "prf": _pick(v.get("prf") or "auto", P1_PRF, "fáze 1: PRF", many=False),
            "dh": _pick(v.get("dh"), P1_DH, "fáze 1: skupina DH"),
            "lifetime_s": _int(v.get("lifetime_s"), 300, 604800, "fáze 1: životnost (s)", 86400),
            "dpd_s": dpd, "dpd_fail": _int(v.get("dpd_fail"), 1, 100, "fáze 1: DPD výpadek po", 5),
            "natt": v.get("natt", True) is not False}


def _p2(v: Any) -> dict:
    if not isinstance(v, dict):
        raise ServiceError("fáze 2: chybí nastavení")
    enc = _pick(v.get("enc"), P2_ENC, "fáze 2: šifrování")
    auth = _pick(v.get("auth") or [], P2_AUTH, "fáze 2: ověření", empty=True)
    if all(e in AEAD for e in enc):
        auth = []                    # AEAD (GCM, ChaCha20) authenticates itself – RouterOS refuses an extra auth
    elif not auth:
        raise ServiceError("fáze 2: šifrování CBC / CTR potřebuje ověření (SHA-256 nebo jiné)")
    return {"enc": enc, "auth": auth, "pfs": _pick(v.get("pfs") or "none", PFS, "fáze 2: PFS", many=False),
            "lifetime_s": _int(v.get("lifetime_s"), 300, 604800, "fáze 2: životnost (s)", 28800),
            "level": _pick(v.get("level") or "unique", LEVELS, "fáze 2: úroveň politiky", many=False)}


def weak_of(v: dict) -> list[str]:
    """Weak choices of a tunnel (for the warning)."""
    used = set(v["p1"]["enc"]) | {v["p1"]["hash"]} | set(v["p1"]["dh"]) | set(v["p2"]["enc"]) | set(v["p2"]["auth"])
    if v["p2"]["pfs"] != "none":
        used.add(v["p2"]["pfs"])
    out = sorted(used & WEAK)
    if v["exchange"] == "aggressive" and v["auth"] != "cert":
        out.append("aggressive")
    return out


def parse_ca(pem: Any) -> dict:
    """Peer CA (PEM) → {pem, subject, not_after, fp}. Only a certificate, never a private key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    s = str(pem or "").strip()
    if not s:
        raise ServiceError("CA protistrany: vlož certifikát ve formátu PEM")
    if len(s) > 16384 or "PRIVATE KEY" in s:
        raise ServiceError("CA protistrany: jen certifikát CA (PEM), nikdy soukromý klíč")
    try:
        c = x509.load_pem_x509_certificate(s.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise ServiceError("CA protistrany: certifikát ve formátu PEM (-----BEGIN CERTIFICATE-----)") from None
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not bc.ca:
            raise ServiceError("CA protistrany: certifikát není certifikační autorita (CA:FALSE)")
    except x509.ExtensionNotFound:
        pass
    out = c.public_bytes(serialization.Encoding.PEM).decode("ascii").strip()
    na = c.not_valid_after_utc if hasattr(c, "not_valid_after_utc") else c.not_valid_after.replace(tzinfo=dt.timezone.utc)
    return {"pem": out, "subject": c.subject.rfc4514_string()[:200], "not_after": na.isoformat(),
            "fp": c.fingerprint(hashes.SHA256()).hex()}


def _site_nets(tx: Tx, site_id: Any) -> list[ipaddress.IPv4Network]:
    from .vpn import _site_nets as nets

    return nets(tx, site_id)


def _gateway(tx: Tx, site_id: Any) -> dict | None:
    from .takeover import _zone_gateway

    _gw, d, why = _zone_gateway(tx, site_id)
    return None if why else d


def _forbidden(tx: Tx, settings: Any, site_id: Any, tunnel_id: Any) -> list[tuple[ipaddress.IPv4Network, str]]:
    """Networks a peer network must not overlap – policies would capture them (management, other VPNs, the site)."""
    out: list[tuple[ipaddress.IPv4Network, str]] = []
    t = getattr(settings, "tunnel", None)
    if t is not None and not t.local:
        out.append((ipaddress.IPv4Network(t.pool), "síť tunelů správy controlleru"))
        try:
            out.append((ipaddress.IPv4Network(f"{t.controller_ip}/32"), "adresa controlleru"))
        except ValueError:
            pass
    for n in _site_nets(tx, site_id):
        out.append((n, f"síť lokality {n}"))
    for r in tx.fetchall("SELECT name, pool::text AS pool FROM vpn_server WHERE site_id = %(s)s", {"s": str(site_id)}):
        out.append((ipaddress.IPv4Network(r["pool"]), f"VPN server {r['name']}"))
    for r in tx.fetchall("SELECT paths FROM s2s_link WHERE site_a = %(s)s OR site_b = %(s)s", {"s": str(site_id)}):
        for p in r["paths"] or []:
            try:
                out.append((ipaddress.IPv4Network(str(p.get("net"))), "síť tunelu WireGuard mezi lokalitami"))
            except (ValueError, AttributeError):
                continue
    for r in tx.fetchall("SELECT name, pairs FROM ipsec_tunnel WHERE site_id = %(s)s AND id IS DISTINCT FROM %(i)s",
                         {"s": str(site_id), "i": _s(tunnel_id)}):
        for p in r["pairs"] or []:
            for k in ("remote", "as"):
                if p.get(k):
                    out.append((ipaddress.IPv4Network(p[k]), f"tunel IPsec {r['name']}"))
    return out


def _free_alias(size: int, used: list[ipaddress.IPv4Network]) -> str:
    for n in ALIAS_BLOCK.subnets(new_prefix=size) if size >= ALIAS_BLOCK.prefixlen else []:
        if not any(n.overlaps(u) for u in used):
            used.append(n)
            return str(n)
    raise ServiceError(f"v {ALIAS_BLOCK} není volná síť /{size} pro překlad – zadej ji ručně")


def _pairs(tx: Tx, settings: Any, site_id: Any, tunnel_id: Any, rows: Any) -> list[dict]:
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_PAIRS:
        raise ServiceError(f"tunel potřebuje 1–{MAX_PAIRS} párů sítí")
    site = _site_nets(tx, site_id)
    pools = [ipaddress.IPv4Network(r["pool"]) for r in
             tx.fetchall("SELECT pool::text AS pool FROM vpn_server WHERE site_id = %(s)s", {"s": str(site_id)})]
    bad = _forbidden(tx, settings, site_id, tunnel_id)
    used = [n for n, _w in bad]
    out, seen = [], set()
    for i, r in enumerate(rows):
        what = f"pár sítí {i + 1}"
        if not isinstance(r, dict):
            raise ServiceError(f"{what}: chybí sítě")
        loc = _net(r.get("local"), f"{what}, naše síť")
        if not any(loc.subnet_of(n) for n in site + pools):
            raise ServiceError(f"{what}: naše síť {loc} musí ležet v síti lokality nebo ve VPN poolu brány")
        rem = _net(r.get("remote"), f"{what}, jejich síť")
        for n, why in bad:
            if rem.overlaps(n):
                raise ServiceError(f"{what}: jejich síť {rem} se překrývá – {why}")
        alias = r.get("as") or None
        if alias == "auto":
            alias = _free_alias(loc.prefixlen, used)
        if alias:
            a = _net(alias, f"{what}, překlad")
            if a.prefixlen != loc.prefixlen:
                raise ServiceError(f"{what}: překlad musí mít stejnou masku jako naše síť (/{loc.prefixlen})")
            for n, why in bad:
                if a.overlaps(n):
                    raise ServiceError(f"{what}: překlad {a} se překrývá – {why}")
            if a.overlaps(rem):
                raise ServiceError(f"{what}: překlad {a} se překrývá s jejich sítí")
            alias = str(a)
            used.append(a)
        key = (str(loc), str(rem))
        if key in seen:
            raise ServiceError(f"{what}: stejný pár sítí je v tunelu dvakrát")
        seen.add(key)
        out.append({"local": str(loc), "remote": str(rem), "as": alias})
    return out


def _host(v: Any) -> str:
    s = str(v or "").strip().lower()
    try:
        ip = ipaddress.IPv4Address(s)
    except ValueError:
        if not HOST_RE.fullmatch(s):
            raise ServiceError("adresa protistrany: veřejná IPv4 adresa nebo jméno (FQDN)") from None
        return s
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        raise ServiceError("adresa protistrany: konkrétní adresa, ne 0.0.0.0 ani multicast")
    return str(ip)


def _psk(v: Any) -> str:
    s = str(v or "")
    if not 8 <= len(s) <= 128 or not re.fullmatch(r"[\x21-\x7e]+", s):
        raise ServiceError("PSK: 8–128 tisknutelných znaků bez mezer a diakritiky")
    return s


def new_psk() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(32))


def validate(tx: Tx, settings: Any, site_id: Any, data: Any, tunnel_id: Any = None, old: dict | None = None) -> dict:
    if not isinstance(data, dict):
        raise ServiceError("tunel musí být objekt")
    nm = str(data.get("name") or "").strip()
    if not NAME_RE.fullmatch(nm):
        raise ServiceError("název tunelu: 1–40 znaků bez uvozovek")
    if old is not None:
        slug = old["slug"]
    else:
        from .vpn import slugify

        auto = slugify(nm, 40).replace("-", "")
        auto = (auto if auto[:1].isalpha() else "t" + auto)[:10]
        slug = str(data.get("slug") or "").strip().lower() or auto
        if not SLUG_RE.fullmatch(slug):
            raise ServiceError("zkratka tunelu: malá písmena a číslice, začíná písmenem, nejvýš 10")
        if tx.fetchone("SELECT 1 FROM ipsec_tunnel WHERE site_id = %(s)s AND slug = %(g)s", {"s": str(site_id), "g": slug}):
            raise ServiceError(f"zkratku {slug} už má jiný tunel")
        if int(tx.fetchone("SELECT count(*) AS n FROM ipsec_tunnel WHERE site_id = %(s)s", {"s": str(site_id)})["n"]) >= MAX_TUNNELS:
            raise ServiceError(f"nejvýš {MAX_TUNNELS} tunelů na lokalitu")
    exchange = _pick(data.get("exchange") or "ike2", EXCHANGES, "režim", many=False)
    auth = _pick(data.get("auth") or "psk", AUTHS, "ověření", many=False)
    my_t, my = _ident(data.get("my_id_type"), data.get("my_id"), "naše ID")
    th_t, th = _ident(data.get("their_id_type"), data.get("their_id"), "jejich ID")
    if exchange == "aggressive" and my_t == "auto" and auth != "cert":
        raise ServiceError("agresivní režim potřebuje naše ID (adresu, jméno nebo e-mail)")
    v = {"name": nm, "slug": slug, "peer_host": _host(data.get("peer_host")),
         "vendor": str(data.get("vendor") or "")[:16] if str(data.get("vendor") or "") in PRESETS else "",
         "exchange": exchange, "passive": data.get("passive") is True, "auth": auth,
         "my_id_type": my_t, "my_id": my, "their_id_type": th_t, "their_id": th,
         "p1": _p1(data.get("p1")), "p2": _p2(data.get("p2")),
         "pairs": _pairs(tx, settings, site_id, tunnel_id, data.get("pairs")),
         "allow_weak": data.get("allow_weak") is True, "mss": data.get("mss", True) is not False,
         "enabled": data.get("enabled", True) is not False}
    weak = weak_of(v)
    if weak and not v["allow_weak"]:
        raise ServiceError(f"slabé volby ({', '.join(weak)}) jen pro starou protistranu – potvrď je výslovně")
    # PSK: None = keep, "" / "new" = generate, otherwise the given one
    psk = data.get("psk")
    if auth in ("psk", "psk_xauth"):
        if psk in (None, "") and (old is None or old["psk_enc"] is None):
            psk = "new"
        v["psk"] = new_psk() if psk == "new" else (_psk(psk) if psk not in (None, "") else None)
    else:
        v["psk"] = None
    if auth == "psk_xauth":
        u = str(data.get("xauth_user") or "").strip()
        if not USER_RE.fullmatch(u):
            raise ServiceError("XAuth: uživatel 1–64 znaků (písmena, číslice, . _ @ -)")
        v["xauth_user"] = u
        pw = data.get("xauth_password")
        if pw in (None, "") and (old is None or old["xauth_enc"] is None):
            raise ServiceError("XAuth: chybí heslo")
        v["xauth_password"] = _psk(pw) if pw not in (None, "") else None
    else:
        v["xauth_user"], v["xauth_password"] = None, None
    ca = data.get("their_ca")
    if ca == "":
        v["their_ca"] = ""             # remove
    elif ca is not None:
        v["their_ca"] = parse_ca(ca)["pem"]
    else:
        v["their_ca"] = None           # keep
    return v


# --- saving ----------------------------------------------------------------------------------------------

def _of_site(tx: Tx, tunnel_id: Any, site_id: Any) -> dict:
    r = tx.fetchone("SELECT * FROM ipsec_tunnel WHERE id = %(i)s AND site_id = %(s)s", {"i": str(tunnel_id), "s": str(site_id)})
    if not r:
        raise NotFound("tunel neexistuje")
    return r


def _seal(tx: Tx, box: SecretBox, tid: str, kind: str, value: str) -> None:
    s = box.seal(value.encode(), _ctx(tid, kind))
    col = "psk" if kind == "psk" else "xauth"
    tx.execute(f"UPDATE ipsec_tunnel SET {col}_enc = %(e)s, {col}_kv = %(v)s WHERE id = %(i)s",
               {"e": s.wrapped_key + s.ciphertext, "v": s.key_version, "i": tid})


KEYS = ("name", "peer_host", "vendor", "exchange", "passive", "auth", "my_id_type", "my_id", "their_id_type", "their_id",
        "p1", "p2", "pairs", "allow_weak", "mss", "enabled", "xauth_user")


def save(db: Database, settings: Any, box: SecretBox, tenant_id: Any, site_id: Any, data: Any, tunnel_id: Any = None,
         user_id: Any = None, ip: str | None = None) -> dict:
    """New or edited tunnel. Returns the PSK only when it was just generated or changed (shown once)."""
    with tenant_scope(db, tenant_id) as tx:
        gw = _gateway(tx, site_id)
        if gw is None:
            raise ServiceError("IPsec jde jen na bráně, kterou controller řídí (převzetí v roli Brána)")
        old = _of_site(tx, tunnel_id, site_id) if tunnel_id is not None else None
        v = validate(tx, settings, site_id, data, tunnel_id, old)
        row = {k: v[k] for k in KEYS}
        if old is not None:
            tid = str(tunnel_id)
            sets = ", ".join(f"{k} = %({k})s" for k in KEYS)
            tx.execute(f"UPDATE ipsec_tunnel SET {sets}, updated_at = now() WHERE id = %(i)s", {**row, "i": tid})
        else:
            cols = ", ".join(KEYS)
            vals = ", ".join(f"%({k})s" for k in KEYS)
            tid = str(tx.fetchone(f"""INSERT INTO ipsec_tunnel (tenant_id, site_id, slug, created_by, {cols})
                                      VALUES (%(t)s, %(s)s, %(slug)s, %(u)s, {vals}) RETURNING id""",
                                  {**row, "t": str(tenant_id), "s": str(site_id), "slug": v["slug"], "u": _s(user_id)})["id"])
        shown = None
        if v["psk"] is not None:
            _seal(tx, box, tid, "psk", v["psk"])
            tx.execute("UPDATE ipsec_tunnel SET psk_gen = psk_gen + 1 WHERE id = %(i)s", {"i": tid})
            shown = v["psk"]
        elif v["auth"] == "cert" and old is not None and old["psk_enc"] is not None:
            tx.execute("UPDATE ipsec_tunnel SET psk_enc = NULL, psk_kv = NULL WHERE id = %(i)s", {"i": tid})
        if v["xauth_password"] is not None:
            _seal(tx, box, tid, "xauth", v["xauth_password"])
            tx.execute("UPDATE ipsec_tunnel SET psk_gen = psk_gen + 1 WHERE id = %(i)s", {"i": tid})
        elif v["auth"] != "psk_xauth":
            tx.execute("UPDATE ipsec_tunnel SET xauth_enc = NULL, xauth_kv = NULL WHERE id = %(i)s", {"i": tid})
        if v["their_ca"] is not None:
            tx.execute("UPDATE ipsec_tunnel SET their_ca = %(c)s WHERE id = %(i)s", {"c": v["their_ca"] or None, "i": tid})
        before = {k: old[k] for k in KEYS} if old else None
        after = {**row, "slug": v["slug"], "psk_changed": v["psk"] is not None,
                 "their_ca": "removed" if v["their_ca"] == "" else ("set" if v["their_ca"] else "kept")}
        audit(tx, "ipsec.save", tenant_id=tenant_id, user_id=user_id, target=f"ipsec:{tid}", before=before, after=after, ip=ip)
        return {"id": tid, "slug": v["slug"], "device_id": str(gw["id"]), "psk": shown, "weak": weak_of(v)}


def delete(db: Database, tenant_id: Any, site_id: Any, tunnel_id: Any, user_id: Any = None, ip: str | None = None) -> dict:
    with tenant_scope(db, tenant_id) as tx:
        old = _of_site(tx, tunnel_id, site_id)
        tx.execute("DELETE FROM ipsec_tunnel WHERE id = %(i)s", {"i": str(tunnel_id)})
        audit(tx, "ipsec.delete", tenant_id=tenant_id, user_id=user_id, target=f"ipsec:{tunnel_id}",
              before={"name": old["name"], "slug": old["slug"], "peer_host": old["peer_host"]}, ip=ip)
        gw = _gateway(tx, site_id)
        return {"device_id": str(gw["id"]) if gw else None}


def renew_cert(db: Database, tenant_id: Any, site_id: Any, tunnel_id: Any, user_id: Any = None,
               ip: str | None = None) -> dict:
    """A new tunnel certificate (new generation) – the gateway creates it at the next reconcile."""
    with tenant_scope(db, tenant_id) as tx:
        old = _of_site(tx, tunnel_id, site_id)
        if old["auth"] != "cert":
            raise ServiceError("tunel nepoužívá certifikáty")
        tx.execute("UPDATE ipsec_tunnel SET cert_gen = cert_gen + 1, updated_at = now() WHERE id = %(i)s", {"i": str(tunnel_id)})
        audit(tx, "ipsec.renew_cert", tenant_id=tenant_id, user_id=user_id, target=f"ipsec:{tunnel_id}",
              before={"cert_gen": old["cert_gen"]}, after={"cert_gen": int(old["cert_gen"]) + 1}, ip=ip)
        gw = _gateway(tx, site_id)
        return {"device_id": str(gw["id"]) if gw else None}


def fill_secrets(tx: Tx, box: SecretBox, script: str) -> str:
    """Substitutes the PSK / XAuth password for tokens (only on delivery to the gateway)."""
    def rep(m: re.Match) -> str:
        kind, hexid = m.group(1), m.group(2)
        tid = f"{hexid[:8]}-{hexid[8:12]}-{hexid[12:16]}-{hexid[16:20]}-{hexid[20:]}"
        col = "psk" if kind == "PSK" else "xauth"
        r = tx.fetchone(f"SELECT {col}_enc AS enc, {col}_kv AS kv FROM ipsec_tunnel WHERE id = %(i)s", {"i": tid})
        if not r or r["enc"] is None:
            raise ValueError("tajemství tunelu IPsec chybí")
        raw = bytes(r["enc"])
        val = box.open(SealedSecret(raw[:60], raw[60:], int(r["kv"] or 1)), _ctx(tid, col)).decode()
        return q(val)
    return TOKEN_RE.sub(rep, script)


# --- model for the gateway (gwcfg) ------------------------------------------------------------------------

def model(tx: Tx, site_id: Any) -> list[dict]:
    """Site tunnels in the shape for the gateway reconcile (no secrets – tokens)."""
    out = []
    gw = _gateway(tx, site_id)
    ident = str((gw or {}).get("identity") or (gw or {}).get("serial") or "gateway")
    for r in tx.fetchall("SELECT * FROM ipsec_tunnel WHERE site_id = %(s)s AND enabled ORDER BY slug", {"s": str(site_id)}):
        tid = str(r["id"])
        cert = None
        if r["auth"] == "cert":
            cn = r["my_id"] if r["my_id_type"] in ("fqdn", "address", "email") else f"{r['slug']}.{ident}".lower()
            san = {"fqdn": f"DNS:{r['my_id']}", "address": f"IP:{r['my_id']}", "email": f"email:{r['my_id']}"}.get(r["my_id_type"], "")
            cert = {"name": cert_name(r["slug"], r["cert_gen"]), "cn": re.sub(r"[^\x20-\x7e]", "", cn)[:64] or r["slug"], "san": san}
        out.append({
            "slug": r["slug"], "name": r["name"], "peer": r["peer_host"], "exchange": r["exchange"], "passive": r["passive"],
            "auth": r["auth"], "secret": _token("PSK", tid) if r["auth"] != "cert" and r["psk_enc"] is not None else None,
            "xauth_user": r["xauth_user"] if r["auth"] == "psk_xauth" else None,
            "xauth_secret": _token("XAUTH", tid) if r["auth"] == "psk_xauth" and r["xauth_enc"] is not None else None,
            "gen": int(r["psk_gen"]), "my_id": ros_id(r["my_id_type"], r["my_id"]),
            "remote_id": ros_id(r["their_id_type"], r["their_id"]), "cert": cert,
            "peer_ca": {"name": peer_ca_name(r["slug"], r["their_ca"]), "pem": r["their_ca"]} if r["auth"] == "cert" and r["their_ca"] else None,
            "p1": r["p1"], "p2": r["p2"], "pairs": r["pairs"], "mss": r["mss"]})
    return out


# --- reconcile -------------------------------------------------------------------------------------------

def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def fingerprint(t: dict) -> str:
    keep = {k: t[k] for k in ("peer", "exchange", "passive", "auth", "secret", "xauth_user", "xauth_secret", "gen",
                              "my_id", "remote_id", "p1", "p2", "pairs")}
    keep["cert"] = (t.get("cert") or {}).get("name")
    keep["ca"] = (t.get("peer_ca") or {}).get("name")
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()[:8]


def _lists(t: dict) -> dict[str, list[str]]:
    """Address lists: local = the real own networks (firewall), remote = peer networks, peer = the peer address."""
    return {local_list(t["slug"]): sorted({p["local"] for p in t["pairs"]}),
            remote_list(t["slug"]): sorted({p["remote"] for p in t["pairs"]}),
            peer_list(t["slug"]): [t["peer"]]}


def _tunnel_lines(t: dict) -> list[str]:
    n, c = q(name(t["slug"])), q(f"{COMMENT} {t['slug']}")
    p1, p2 = t["p1"], t["p2"]
    dpd = _ros_time(p1["dpd_s"]) if p1["dpd_s"] else "disable-dpd"
    pc = q(f"{COMMENT} {t['slug']} {fingerprint(t)}")
    out = [f"/ip ipsec profile add name={n} hash-algorithm={p1['hash']} prf-algorithm={p1['prf']} "
           f"enc-algorithm={','.join(p1['enc'])} dh-group={','.join(p1['dh'])} lifetime={_ros_time(p1['lifetime_s'])} "
           f"dpd-interval={dpd} dpd-maximum-failures={p1['dpd_fail']} nat-traversal={'yes' if p1['natt'] else 'no'}",
           f"/ip ipsec proposal add name={n} auth-algorithms={','.join(p2['auth']) if p2['auth'] else q('')} "
           f"enc-algorithms={','.join(p2['enc'])} lifetime={_ros_time(p2['lifetime_s'])} pfs-group={p2['pfs']}",
           f"/ip ipsec peer add name={n} address={q(t['peer'])} exchange-mode={t['exchange']} profile={n} "
           f"passive={'yes' if t['passive'] else 'no'} send-initial-contact=yes comment={pc}"]
    ids = f"my-id={q(t['my_id'])} remote-id={q(t['remote_id'])}"
    if t["auth"] == "cert":
        out.append(f"/ip ipsec identity add peer={n} auth-method=digital-signature certificate={q(t['cert']['name'])} "
                   f"{ids} generate-policy=no comment={c}")
    elif t["auth"] == "psk_xauth":
        out.append(f'/ip ipsec identity add peer={n} auth-method=pre-shared-key-xauth secret="{t["secret"]}" '
                   f'username={q(t["xauth_user"])} password="{t["xauth_secret"]}" {ids} generate-policy=no comment={c}')
    else:
        out.append(f'/ip ipsec identity add peer={n} auth-method=pre-shared-key secret="{t["secret"]}" '
                   f"{ids} generate-policy=no comment={c}")
    for p in t["pairs"]:
        out.append(f"/ip ipsec policy add peer={n} tunnel=yes src-address={p['as'] or p['local']} dst-address={p['remote']} "
                   f"proposal={n} level={p2['level']} comment={c}")
    return out


def _remove_lines(slug: str) -> list[str]:
    n, c = q(name(slug)), q(f"{COMMENT} {slug}")
    return [f"/ip ipsec policy remove [find comment={c}]", f"/ip ipsec identity remove [find peer={n}]",
            f"/ip ipsec peer remove [find name={n}]", f"/ip ipsec profile remove [find name={n}]",
            f"/ip ipsec proposal remove [find name={n}]"]


def _fw_lines(t: dict) -> list[str]:
    s = t["slug"]
    c = q(f"{FW_PREFIX}ipsec {s}")
    loc, rem, peer = q(local_list(s)), q(remote_list(s)), q(peer_list(s))
    inp = f'place-before=[find comment="{FW_PREFIX}input vychozi zakaz"]'
    ft = f'place-before=[find comment="{FW_PREFIX}fasttrack"]'
    return [f"/ip firewall filter add chain=input action=accept protocol=udp dst-port=500,4500 src-address-list={peer} comment={c} {inp}",
            f"/ip firewall filter add chain=input action=accept protocol=ipsec-esp src-address-list={peer} comment={c} {inp}",
            f"/ip firewall filter add chain=forward action=accept ipsec-policy=in,ipsec src-address-list={rem} "
            f"dst-address-list={loc} comment={c} {ft}",
            f"/ip firewall filter add chain=forward action=accept ipsec-policy=out,ipsec src-address-list={loc} "
            f"dst-address-list={rem} comment={c} {ft}"]


def _nat_lines(t: dict) -> list[str]:
    """Exemption from masquerade; translated pairs get netmap above it (srcnat to the alias, dstnat back)."""
    s = t["slug"]
    c, cm = q(f"{COMMENT} {s}"), q(f"{COMMENT} {s} map")
    out = [f"/ip firewall nat add chain=srcnat action=accept src-address={p['local']} dst-address={p['remote']} "
           f"comment={c} place-before=0" for p in t["pairs"] if not p["as"]]
    for p in t["pairs"]:
        if p["as"]:
            out.append(f"/ip firewall nat add chain=srcnat action=netmap src-address={p['local']} dst-address={p['remote']} "
                       f"to-addresses={p['as']} comment={cm} place-before=0")
            out.append(f"/ip firewall nat add chain=dstnat action=netmap src-address={p['remote']} dst-address={p['as']} "
                       f"to-addresses={p['local']} comment={cm} place-before=0")
    return out


def _mss_lines(t: dict) -> list[str]:
    s = t["slug"]
    c = q(f"{COMMENT} mss {s}")
    loc, rem = q(local_list(s)), q(remote_list(s))
    return [f"/ip firewall mangle add chain=forward action=change-mss new-mss=1360 protocol=tcp tcp-flags=syn tcp-mss=1361-65535 "
            f"src-address-list={a} dst-address-list={b} passthrough=yes comment={c}" for a, b in ((loc, rem), (rem, loc))]


def _cert_lines(t: dict) -> list[str]:
    c = t["cert"]
    san = f" subject-alt-name={c['san']}" if c["san"] else ""
    n = q(c["name"])
    return [f":if ([:len [/certificate find name={n} private-key=yes]] = 0) do={{ /certificate remove [find name={n}]; "
            f"/certificate add name={n} common-name={q(c['cn'])}{san} key-size=prime256v1 days-valid=730 "
            f"key-usage=digital-signature,key-encipherment,tls-server,tls-client; /certificate sign {n} ca={q(CA)}; :delay 5s }}"]


CA_LINE = (f':if ([:len [/certificate find name="{CA}" private-key=yes]] = 0) do={{ /certificate remove [find name="{CA}"]; '
           f'/certificate add name="{CA}" common-name="{CA}" key-size=prime256v1 days-valid=3650 '
           f'key-usage=key-cert-sign,crl-sign; /certificate sign "{CA}"; :delay 5s }}')


def _peer_ca_lines(slug: str, ca: dict) -> list[str]:
    f = q(f"mtc-ipsec-{slug}-ca.crt")
    return [f"/file add name={f} contents={q_source(ca['pem'])}",
            f'/certificate import file-name={f} name={q(ca["name"])} passphrase="" trusted=yes',
            f"/file remove [find name={f}]"]


def reconcile(inv: dict, tunnels: list[dict]) -> tuple[list[tuple[str, str]], list[str]]:
    """IPsec tunnels on the gateway: objects, address lists, NAT, firewall, MSS, certificates; removed tunnels go.
    (step, revert) like gwcfg.reconcile."""
    pairs: list[tuple[str, str]] = []
    changes: list[str] = []
    peers = {str(p.get("name")): p for p in _rows(inv, "ipsec_peers") if str(p.get("name") or "").startswith("mtc-ipsec-")}
    pol: dict[str, int] = {}
    for p in _rows(inv, "ipsec_policies"):
        cm = str(p.get("comment") or "")
        if cm.startswith(COMMENT + " ") and str(p.get("dynamic")).lower() != "true":
            pol[cm] = pol.get(cm, 0) + 1
    certs = {str(c.get("name")) for c in _rows(inv, "certificates")}
    alists: dict[str, set[str]] = {}
    for r in _rows(inv, "fw_addrlists"):
        n = str(r.get("list") or "")
        if n.startswith("ipsec-"):
            alists.setdefault(n, set()).add(str(r.get("address")))
    fw: dict[str, int] = {}
    for r in _rows(inv, "fw_filter"):
        cm = str(r.get("comment") or "")
        if cm.startswith(f"{FW_PREFIX}ipsec "):
            fw[cm] = fw.get(cm, 0) + 1
    nat: dict[str, list[dict]] = {}
    for r in _rows(inv, "fw_nat"):
        cm = str(r.get("comment") or "")
        if cm.startswith(COMMENT + " "):
            nat.setdefault(cm, []).append(r)
    mangle: dict[str, int] = {}
    for r in _rows(inv, "fw_mangle"):
        cm = str(r.get("comment") or "")
        if cm.startswith(COMMENT + " mss "):
            mangle[cm] = mangle.get(cm, 0) + 1
    want_lists: dict[str, list[str]] = {}
    if any(t["auth"] == "cert" for t in tunnels) and CA not in certs:
        pairs.append((CA_LINE, ""))
        changes.append("IPsec: certifikační autorita brány mtc-ipsec-ca (klíč vznikne na bráně a neopustí ji)")
    for t in tunnels:
        s, label = t["slug"], f"IPsec {t['name']}"
        want_lists.update(_lists(t))
        if t["auth"] in ("psk", "psk_xauth") and not t["secret"]:
            changes.append(f"{label}: chybí PSK – tunel se nevytvoří")
            continue
        if t["auth"] == "cert":
            if t["cert"]["name"] not in certs:
                for ln in _cert_lines(t):
                    pairs.append((ln, ""))
                changes.append(f"{label}: certifikát brány {t['cert']['name']} (klíč vznikne na bráně)")
            if t["peer_ca"] and t["peer_ca"]["name"] not in certs:
                for ln in _peer_ca_lines(s, t["peer_ca"]):
                    pairs.append((ln, ""))
                changes.append(f"{label}: nahrát CA protistrany jako důvěryhodnou")
            elif not t["peer_ca"]:
                changes.append(f"{label}: chybí CA protistrany – certifikát protistrany brána neověří")
        n = name(s)
        cur = peers.get(n)
        want_c = f"{COMMENT} {s} {fingerprint(t)}"
        if cur is None or str(cur.get("comment") or "") != want_c or pol.get(f"{COMMENT} {s}", 0) != len(t["pairs"]):
            for ln in _remove_lines(s):
                pairs.append((ln, ""))
            for ln in _tunnel_lines(t):
                pairs.append((ln, ""))
            for ln in reversed(_remove_lines(s)):
                pairs.append(("", ln))
            nets = ", ".join(f"{p['as'] or p['local']} ↔ {p['remote']}" for p in t["pairs"])
            changes.append(f"{label}: nový tunel k {t['peer']} – {nets}" if cur is None else
                           f"{label}: změna nastavení, tunel k {t['peer']} se znovu sestaví – {nets}")
        c_fw = f"{FW_PREFIX}ipsec {s}"
        if fw.get(c_fw, 0) != 4:
            if c_fw in fw:
                pairs.append((f"/ip firewall filter remove [find comment={q(c_fw)}]", ""))
            for ln in _fw_lines(t):
                pairs.append((ln, ""))
            pairs.append(("", f"/ip firewall filter remove [find comment={q(c_fw)}]"))
            changes.append(f"{label}: firewall – IKE a ESP jen z protistrany, provoz párů sítí mimo FastTrack")
        c_nat, c_map = f"{COMMENT} {s}", f"{COMMENT} {s} map"
        cur_nat = sorted(_nat_key(r) for r in nat.get(c_nat, []) + nat.get(c_map, []))
        if cur_nat != sorted(_nat_key_of_line(ln) for ln in _nat_lines(t)):
            for cm in (c_map, c_nat):
                if cm in nat:
                    pairs.append((f"/ip firewall nat remove [find comment={q(cm)}]", ""))
            for ln in _nat_lines(t):
                pairs.append((ln, ""))
            pairs.append(("", f"/ip firewall nat remove [find comment={q(c_nat)}]"))
            pairs.append(("", f"/ip firewall nat remove [find comment={q(c_map)}]"))
            changes.append(f"{label}: výjimka z NAT před maškarádou a překlad sítí (netmap)" if any(p["as"] for p in t["pairs"])
                           else f"{label}: výjimka z NAT před maškarádou")
        c_mss = f"{COMMENT} mss {s}"
        if t["mss"] and mangle.get(c_mss, 0) != 2:
            if c_mss in mangle:
                pairs.append((f"/ip firewall mangle remove [find comment={q(c_mss)}]", ""))
            for ln in _mss_lines(t):
                pairs.append((ln, ""))
            pairs.append(("", f"/ip firewall mangle remove [find comment={q(c_mss)}]"))
        elif not t["mss"] and c_mss in mangle:
            pairs.append((f"/ip firewall mangle remove [find comment={q(c_mss)}]", ""))
        # old certificates of the tunnel (previous generation, replaced peer CA) – after the identity switched
        keep = {(t.get("cert") or {}).get("name"), (t.get("peer_ca") or {}).get("name")}
        for c in sorted(certs):
            if c.startswith(f"mtc-ipsec-{s}-") and c not in keep:
                pairs.append((f"/certificate remove [find name={q(c)}]", ""))
    for lname, nets in sorted(want_lists.items()):
        if set(nets) != alists.get(lname, set()):
            tag = q(f"{COMMENT} {lname}")
            if lname in alists:
                pairs.append((f"/ip firewall address-list remove [find list={q(lname)}]", ""))
            for a in nets:
                pairs.append((f"/ip firewall address-list add list={q(lname)} address={q(a)} comment={tag}", ""))
            pairs.append(("", f"/ip firewall address-list remove [find list={q(lname)}]"))
    # removed tunnels
    slugs = {t["slug"] for t in tunnels}
    gone = {n[len("mtc-ipsec-"):] for n in peers} | {c.split(" ")[1] for c in pol} | \
           {c[len(FW_PREFIX) + len("ipsec "):] for c in fw} | {c.split(" ")[1] for c in nat} | \
           {c.split(" ")[2] for c in mangle}
    for s in sorted(gone - slugs):
        if not SLUG_RE.fullmatch(s):
            continue
        for ln in _remove_lines(s):
            pairs.append((ln, ""))
        for cm in (f"{COMMENT} {s} map", f"{COMMENT} {s}"):
            if cm in nat:
                pairs.append((f"/ip firewall nat remove [find comment={q(cm)}]", ""))
        if f"{FW_PREFIX}ipsec {s}" in fw:
            pairs.append((f"/ip firewall filter remove [find comment={q(f'{FW_PREFIX}ipsec {s}')}]", ""))
        if f"{COMMENT} mss {s}" in mangle:
            pairs.append((f"/ip firewall mangle remove [find comment={q(f'{COMMENT} mss {s}')}]", ""))
        for c in sorted(certs):
            if c.startswith(f"mtc-ipsec-{s}-"):
                pairs.append((f"/certificate remove [find name={q(c)}]", ""))
        changes.append(f"tunel IPsec {s}: zrušit")
    for lname in sorted(set(alists) - set(want_lists)):
        if re.fullmatch(r"ipsec-[a-z][a-z0-9]{0,9}-(local|remote|peer)", lname):
            pairs.append((f"/ip firewall address-list remove [find list={q(lname)}]", ""))
    return pairs, changes


def _nat_key(r: dict) -> str:
    return "|".join(str(r.get(k) or "") for k in ("chain", "action", "src-address", "dst-address", "to-addresses"))


def _nat_key_of_line(ln: str) -> str:
    def f(k: str) -> str:
        m = re.search(rf"(?:^| ){re.escape(k)}=(\"[^\"]*\"|\S+)", ln)
        return m.group(1).strip('"') if m else ""
    return "|".join(f(k) for k in ("chain", "action", "src-address", "dst-address", "to-addresses"))


# --- state and view --------------------------------------------------------------------------------------

HINTS = (
    (re.compile(r"no suitable proposal|NO.PROPOSAL.CHOSEN|failed to get valid proposal|no proposal chosen", re.I),
     "algoritmy se neshodují – porovnej šifrování, hash a skupinu DH obou fází s protistranou"),
    (re.compile(r"AUTHENTICATION.FAILED|authentication failed|invalid (pre-shared|PSK)|hash mismatch", re.I),
     "ověření selhalo – nesedí PSK nebo certifikát"),
    (re.compile(r"ID.*(not match|mismatch)|identity not found|no identity", re.I),
     "ID nesedí – zkontroluj naše a jejich ID (adresa / FQDN / e-mail)"),
    (re.compile(r"certificate|verify", re.I), "certifikát protistrany nejde ověřit – chybí nebo nesedí jejich CA"),
    (re.compile(r"TS_UNACCEPTABLE|traffic selector", re.I), "páry sítí nesedí s nastavením protistrany"),
    (re.compile(r"phase1 negotiation failed due to time up|no response|peer not responding|timeout", re.I),
     "protistrana neodpovídá – adresa, jejich firewall nebo UDP 500/4500 po cestě"),
)


def hint(messages: list[str]) -> str | None:
    for m in messages:
        for rx, text in HINTS:
            if rx.search(m):
                return text
    return None


def _ts(v: Any) -> dt.datetime | None:
    """invalid-after from RouterOS (`2027-03-01 10:00:00` or `mar/01/2027 10:00:00`) → datetime UTC."""
    s = str(v or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%b/%d/%Y %H:%M:%S"):
        try:
            return dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def tunnel_state(inv: dict, t: dict) -> dict:
    """State of one tunnel on the gateway: on the gateway at all, phase 1 (active peer), phase 2 (policies)."""
    n = name(t["slug"])
    peer = next((p for p in _rows(inv, "ipsec_peers") if str(p.get("name")) == n), None)
    pa = next((p for p in _rows(inv, "ipsec_peer_addr") if str(p.get("name")) == n), None)
    addr = str((pa or {}).get("current-address") or "").split("/")[0]
    hosts = {t["peer_host"], addr} - {""}
    act = next((a for a in _rows(inv, "ipsec_active") if str(a.get("remote-address") or "").split(":")[0] in hosts
                or str(a.get("id") or "").split(":")[0] in hosts), None)
    pols = [p for p in _rows(inv, "ipsec_policies") if str(p.get("comment") or "") == f"{COMMENT} {t['slug']}"]
    est = [p for p in pols if str(p.get("ph2-state") or "") == "established"]
    ph1 = str((act or {}).get("state") or "") or ("established" if est else None)
    return {"on_gateway": peer is not None, "address": addr or None, "phase1": ph1, "uptime": (act or {}).get("uptime"),
            "rx": (act or {}).get("rx-bytes"), "tx": (act or {}).get("tx-bytes"),
            "pairs_up": len(est), "pairs": len(pols),
            "pair_state": {f"{p.get('src-address')}>{p.get('dst-address')}": str(p.get("ph2-state") or "") for p in pols}}


def _status(t: dict, st: dict) -> str:
    if not t["enabled"]:
        return "off"
    if not st["on_gateway"]:
        return "waiting"
    if st["phase1"] == "established" and st["pairs"] and st["pairs_up"] == st["pairs"]:
        return "up"
    if st["phase1"] == "established" or st["pairs_up"]:
        return "partial"
    return "down"


def _logs(tx: Tx, device_id: Any, hosts: set[str]) -> list[str]:
    if not hosts:
        return []
    rows = tx.fetchall("""SELECT message FROM device_log WHERE device_id = %(d)s AND topics LIKE '%%ipsec%%'
                          AND at > now() - interval '2 hours' ORDER BY at DESC LIMIT 200""", {"d": str(device_id)})
    return [r["message"] for r in rows if any(h in r["message"] for h in hosts)]


def view(tx: Tx, site_id: Any) -> dict:
    """For Settings → VPN → IPsec: the site's tunnels with state, our certificates, presets and allowed choices."""
    from . import inventory

    gw = _gateway(tx, site_id)
    inv = inventory.load(tx, gw["id"], ["ipsec_peers", "ipsec_peer_addr", "ipsec_policies", "ipsec_active", "certificates", "cloud"]) if gw else {}
    certs = {str(c.get("name")): c for c in _rows(inv, "certificates")}
    tunnels = []
    for r in tx.fetchall("SELECT * FROM ipsec_tunnel WHERE site_id = %(s)s ORDER BY name", {"s": str(site_id)}):
        st = tunnel_state(inv, r)
        status = _status(r, st)
        why = None
        if gw and status in ("down", "partial"):
            why = hint(_logs(tx, gw["id"], {r["peer_host"], st["address"] or ""} - {""}))
        ca = None
        if r["their_ca"]:
            try:
                ca = {k: v for k, v in parse_ca(r["their_ca"]).items() if k != "pem"}
            except ServiceError:
                ca = None
        cn = cert_name(r["slug"], r["cert_gen"])
        mine = certs.get(cn) if r["auth"] == "cert" else None
        v = {k: r[k] for k in KEYS}
        tunnels.append({**v, "id": str(r["id"]), "slug": r["slug"], "has_psk": r["psk_enc"] is not None,
                        "has_xauth": r["xauth_enc"] is not None, "state": st, "status": status, "why": why,
                        "weak": weak_of(r), "peer_ca": ca, "cert": {"name": cn, "on_gateway": mine is not None,
                                                                    "not_after": (mine or {}).get("invalid-after"),
                                                                    "cn": (mine or {}).get("common-name")} if r["auth"] == "cert" else None,
                        "lists": [local_list(r["slug"]), remote_list(r["slug"]), peer_list(r["slug"])]})
    from .gwcfg import cloud_of, cloud_on

    cloud = cloud_of(inv) if gw else None
    ca = certs.get(CA)
    return {"managed": gw is not None, "gateway": {"id": str(gw["id"]), "name": gw["identity"] or gw["serial"]} if gw else None,
            "our_address": {"ddns": str((cloud or {}).get("dns-name") or "") if cloud_on(cloud) else "",
                            "public": str((cloud or {}).get("public-address") or "")},
            "ca": {"on_gateway": ca is not None, "not_after": (ca or {}).get("invalid-after"),
                   "fingerprint": (ca or {}).get("fingerprint")},
            "site_nets": [str(n) for n in _site_nets(tx, site_id)], "tunnels": tunnels,
            "presets": PRESETS, "default_preset": DEFAULT_PRESET,
            "choices": {"p1_enc": P1_ENC, "p1_hash": P1_HASH, "p1_prf": P1_PRF, "p1_dh": P1_DH, "p2_enc": P2_ENC,
                        "p2_auth": P2_AUTH, "pfs": PFS, "levels": LEVELS, "weak": sorted(WEAK), "aead": sorted(AEAD)}}


def export_ca(db: Database, box: SecretBox, tenant_id: Any, site_id: Any) -> str:
    """Our CA (public certificate, PEM) from the gateway – for the peer. The gateway exports it into a file, the
    controller reads it and deletes the file; a private key would never be accepted."""
    from cryptography import x509

    from .services import device_api

    with tenant_scope(db, tenant_id) as tx:
        gw = _gateway(tx, site_id)
        if gw is None:
            raise ServiceError("IPsec jde jen na bráně, kterou controller řídí")
        dev = tx.fetchone("""SELECT id, host(tunnel_ip) AS tunnel_ip, api_cert_fingerprint AS fp FROM device
                             WHERE id = %(d)s""", {"d": str(gw["id"])})
        api = device_api(tx, box, dev, timeout=20)
    fname = "mtc-ipsec-ca-export"
    try:
        found = api.get("/certificate", **{"name": CA, ".proplist": "name"})
        if not found:
            raise ServiceError("CA brány zatím neexistuje – vznikne s prvním tunelem s certifikáty")
        api.post("/certificate/export-certificate", {"numbers": CA, "type": "pem", "file-name": fname})
        files = api.get("/file", **{"name": f"{fname}.crt", ".proplist": "name,contents"})
        pem = str((files[0] if files else {}).get("contents") or "")
        try:
            api.post("/file/remove", {"numbers": f"{fname}.crt"})
        except Exception:  # noqa: BLE001 – the file is public; leaving it is not a leak
            pass
    finally:
        api.close()
    if "PRIVATE KEY" in pem:
        raise ServiceError("brána vrátila i soukromý klíč – export zastaven")
    try:
        x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise ServiceError("brána nevrátila certifikát CA ve formátu PEM") from None
    return pem.strip() + "\n"


def alerts(tx: Tx) -> list[dict]:
    """Tunnel down / partly down; certificates expiring within 30 days (ours on the gateway, the peer CA)."""
    from . import inventory

    out = []
    now = dt.datetime.now(dt.timezone.utc)
    by_site: dict[str, tuple[dict | None, dict]] = {}
    for r in tx.fetchall("SELECT * FROM ipsec_tunnel WHERE enabled ORDER BY site_id, slug"):
        sk = str(r["site_id"])
        if sk not in by_site:
            gw = _gateway(tx, r["site_id"])
            by_site[sk] = (gw, inventory.load(tx, gw["id"], ["ipsec_peers", "ipsec_peer_addr", "ipsec_policies", "ipsec_active", "certificates"]) if gw else {})
        gw, inv = by_site[sk]
        if not gw:
            continue
        st = tunnel_state(inv, r)
        base = {"tenant_id": r["tenant_id"], "device_id": str(gw["id"]), "subject": str(r["id"])}
        status = _status(r, st)
        if status in ("down", "partial"):
            why = hint(_logs(tx, gw["id"], {r["peer_host"], st["address"] or ""} - {""}))
            msg = (f"IPsec {r['name']}: tunel k {r['peer_host']} neběží" if status == "down" else
                   f"IPsec {r['name']}: běží {st['pairs_up']} z {st['pairs']} párů sítí")
            out.append({**base, "kind": "ipsec_down", "severity": "critical" if status == "down" else "warning",
                        "message": msg + (f" – {why}" if why else "")})
        certs = {str(c.get("name")): c for c in _rows(inv, "certificates")}
        if r["auth"] == "cert":
            cn = cert_name(r["slug"], r["cert_gen"])
            ends = [("own", cn, _ts((certs.get(cn) or {}).get("invalid-after")))]
            if r["their_ca"]:
                try:
                    ends.append(("peer", "peer-ca", dt.datetime.fromisoformat(parse_ca(r["their_ca"])["not_after"])))
                except ServiceError:
                    pass
            for kind, what, end in ends:
                if end is None:
                    continue
                days = (end - now).days
                if days > 30:
                    continue
                if kind == "own":
                    msg = (f"IPsec {r['name']}: certifikát brány {what} vypršel – obnov ho v Nastavení → VPN → IPsec" if days <= 0
                           else f"IPsec {r['name']}: certifikát brány {what} vyprší za {days} dní – obnov ho v Nastavení → VPN → IPsec")
                else:
                    msg = (f"IPsec {r['name']}: CA protistrany vypršela – vyžádej si od protistrany novou" if days <= 0
                           else f"IPsec {r['name']}: CA protistrany vyprší za {days} dní – vyžádej si od protistrany novou")
                out.append({**base, "subject": f"{r['id']}:{what}", "kind": "ipsec_cert",
                            "severity": "critical" if days <= 0 else "warning", "message": msg})
    return out
