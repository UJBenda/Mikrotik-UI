"""Static DNS records on the managed gateway and a check whether networks and VPNs see them (mockup 47).

- Records (A, CNAME) are in `site_policy` (module `dns_static`) and are part of the gateway model: the reconcile
  (gwcfg) adds / changes / removes records with the comment `mtc-dns`. Manual records on the gateway (another
  comment) are shown and left alone; the same manual record that the admin adopts into the list gets the comment
  `mtc-dns`.
- Check: every site network (DNS in DHCP on the gateway) and every VPN server – do clients get the gateway DNS?
  Otherwise they do not see the gateway's records. A mismatch can be confirmed for a network as intended (guests with
  public DNS); an alert only when the site has records and has not turned alerts off. Also: the gateway accepts
  queries (allow-remote-requests) and the firewall lets DNS in from the zone.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .db import Database, Tx, tenant_scope
from .routeros import q
from .services import NotFound, ServiceError, _s, audit

MODULE = "dns_static"
COMMENT = "mtc-dns"
MAX_RECORDS = 200
NAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
NOTE_RE = re.compile(r"^[^\x00-\x1f]{0,100}$")


def get(tx: Tx, site_id: Any) -> dict:
    r = tx.fetchone("SELECT data FROM site_policy WHERE site_id = %(s)s AND module = %(m)s", {"s": str(site_id), "m": MODULE})
    d = (r["data"] if r else None) or {}
    return {"records": list(d.get("records") or []), "alert": d.get("alert", True) is not False, "ack": dict(d.get("ack") or {})}


def _save(tx: Tx, tenant_id: Any, site_id: Any, data: dict, user_id: Any) -> None:
    tx.execute("""INSERT INTO site_policy (tenant_id, site_id, module, data, updated_by)
                  VALUES (%(t)s, %(s)s, %(m)s, %(d)s, %(u)s)
                  ON CONFLICT (site_id, module) DO UPDATE SET data = EXCLUDED.data, updated_at = now(),
                      updated_by = coalesce(EXCLUDED.updated_by, site_policy.updated_by)""",
               {"t": str(tenant_id), "s": str(site_id), "m": MODULE, "d": data, "u": _s(user_id)})


def validate(records: Any) -> list[dict]:
    if not isinstance(records, list):
        raise ServiceError("záznamy DNS musí být seznam")
    if len(records) > MAX_RECORDS:
        raise ServiceError(f"nejvýš {MAX_RECORDS} záznamů")
    out, seen = [], set()
    for r in records:
        if not isinstance(r, dict):
            raise ServiceError("záznam DNS musí být objekt")
        name = str(r.get("name") or "").strip().lower().rstrip(".")
        typ = str(r.get("type") or "A").upper()
        value = str(r.get("value") or "").strip().rstrip(".")
        note = str(r.get("note") or "").strip()
        if not NAME_RE.fullmatch(name) or "." not in name:
            raise ServiceError(f"jméno {name or '(prázdné)'}: celé jméno jako server.firma.local")
        if typ == "A":
            try:
                value = str(ipaddress.IPv4Address(value))
            except ValueError:
                raise ServiceError(f"{name}: záznam A potřebuje IPv4 adresu") from None
        elif typ == "CNAME":
            value = value.lower()
            if not NAME_RE.fullmatch(value) or value == name:
                raise ServiceError(f"{name}: CNAME ukazuje na jiné jméno (třeba server.firma.local)")
        else:
            raise ServiceError(f"{name}: typ A nebo CNAME")
        if not NOTE_RE.fullmatch(note):
            raise ServiceError(f"{name}: poznámka nejvýš 100 znaků")
        if (name, typ) in seen:
            raise ServiceError(f"{name} {typ} je v seznamu dvakrát")
        if typ == "CNAME" and any(n == name for n, _t in seen) or typ == "A" and (name, "CNAME") in seen:
            raise ServiceError(f"{name}: CNAME nejde mít spolu s jiným záznamem stejného jména")
        seen.add((name, typ))
        out.append({"name": name, "type": typ, "value": value, "note": note})
    return out


def model(tx: Tx, site_id: Any) -> list[dict]:
    """Records for the gateway model (gwcfg)."""
    return [{"name": r["name"], "type": r["type"], "value": r["value"]} for r in get(tx, site_id)["records"]]


def _gateway(tx: Tx, site_id: Any) -> dict:
    from .takeover import _zone_gateway

    _gw, d, why = _zone_gateway(tx, site_id)
    if why:
        raise ServiceError(why)
    return d


def save_records(db: Database, tenant_id: Any, site_id: Any, records: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """Saves the record list; deployment (gateway reconcile) is started by the caller."""
    new = validate(records)
    with tenant_scope(db, tenant_id) as tx:
        d = _gateway(tx, site_id)
        cur = get(tx, site_id)
        _save(tx, tenant_id, site_id, {**cur, "records": new}, user_id)
        audit(tx, "dns.records_save", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"records": cur["records"]}, after={"records": new}, ip=ip)
    return {"device_id": str(d["id"]), "records": new}


def set_options(db: Database, tenant_id: Any, site_id: Any, data: Any, user_id: Any = None, ip: str | None = None) -> dict:
    """{alert: bool} = alert on a mismatch; {ack: key, value: DNS} = the mismatch is intended; {unack: key}."""
    if not isinstance(data, dict):
        raise ServiceError("nastavení musí být objekt")
    with tenant_scope(db, tenant_id) as tx:
        if not tx.fetchone("SELECT 1 FROM site WHERE id = %(s)s", {"s": str(site_id)}):
            raise NotFound("lokalita neexistuje")
        cur = get(tx, site_id)
        new = {**cur, "ack": dict(cur["ack"])}
        if "alert" in data:
            new["alert"] = bool(data["alert"])
        if data.get("ack"):
            k = str(data["ack"])
            if not re.fullmatch(r"(net|vpn):[0-9a-f./:-]{1,60}", k):
                raise ServiceError("neplatná síť")
            new["ack"][k] = str(data.get("value") or "")[:200]
        if data.get("unack"):
            new["ack"].pop(str(data["unack"]), None)
        _save(tx, tenant_id, site_id, new, user_id)
        audit(tx, "dns.check_options", tenant_id=tenant_id, user_id=user_id, target=f"site:{site_id}",
              before={"alert": cur["alert"], "ack": cur["ack"]}, after={"alert": new["alert"], "ack": new["ack"]}, ip=ip)
    return {"alert": new["alert"], "ack": new["ack"]}


# --- gateway reconcile ------------------------------------------------------------------------------------------

def _line(r: dict, comment: str = COMMENT) -> str:
    val = f"address={q(r['value'])}" if r["type"] == "A" else f"cname={q(r['value'])}"
    return f'/ip dns static add name={q(r["name"])} type={r["type"]} {val} comment="{comment}"'


def _cur_value(r: dict) -> str:
    return str(r.get("address") or "") if str(r.get("type") or "A").upper() == "A" else str(r.get("cname") or "").rstrip(".")


def reconcile(inv: dict, want: list[dict]) -> tuple[list[tuple[str, str]], list[str]]:
    """mtc-dns records on the gateway by the list. Without the `dns_static` inventory nothing (we do not know what is on the gateway)."""
    rows = inv.get("dns_static")
    if not isinstance(rows, list):
        return [], []
    pairs: list[tuple[str, str]] = []
    changes: list[str] = []
    mine: dict[tuple[str, str], dict] = {}
    manual: dict[tuple[str, str], dict] = {}
    for r in rows:
        if not isinstance(r, dict) or str(r.get("dynamic")) in ("true", "True"):
            continue
        k = (str(r.get("name") or "").lower(), str(r.get("type") or "A").upper())
        (mine if str(r.get("comment") or "") == COMMENT else manual)[k] = r
    wanted = {(w["name"], w["type"]): w for w in want}
    for k, w in wanted.items():
        cur = mine.get(k)
        find = f'[find comment="{COMMENT}" name={q(w["name"])} type={w["type"]}]'
        if cur is None:
            m = manual.get(k)
            if m is not None and _cur_value(m) == w["value"]:
                # the same manual record – adopt it (comment only)
                val = f"address={q(w['value'])}" if w["type"] == "A" else f"cname={q(w['value'])}"
                mf = f'[find where name={q(w["name"])} and type={w["type"]} and {val} and comment!="{COMMENT}"]'
                old_c = str(m.get("comment") or "")
                old_c = old_c if re.fullmatch(r"[ -~]{0,100}", old_c) and '"' not in old_c and "\\" not in old_c else ""
                pairs.append((f'/ip dns static set {mf} comment="{COMMENT}"',
                              f'/ip dns static set {find} comment={q(old_c)}'))
                changes.append(f"DNS {w['name']}: převzít ruční záznam")
            else:
                pairs.append((_line(w), f"/ip dns static remove {find}"))
                changes.append(f"DNS {w['name']} {w['type']} {w['value']}")
        elif _cur_value(cur) != w["value"] or str(cur.get("disabled")) in ("true", "True"):
            old = {"name": w["name"], "type": w["type"], "value": _cur_value(cur)}
            pairs.append((f"/ip dns static remove {find}", _line(old)))
            pairs.append((_line(w), f"/ip dns static remove {find}"))
            changes.append(f"DNS {w['name']}: {_cur_value(cur)} → {w['value']}")
    for k, cur in sorted(mine.items()):
        if k in wanted:
            continue
        old = {"name": k[0], "type": k[1], "value": _cur_value(cur)}
        pairs.append((f'/ip dns static remove [find comment="{COMMENT}" name={q(k[0])} type={k[1]}]', _line(old)))
        changes.append(f"DNS {k[0]}: odebrat")
    return pairs, changes


# --- DNS check in networks ----------------------------------------------------------------------------------

def _classify(dns: list[str], gw: str | None) -> str:
    if not dns:
        return "none"
    if gw and dns[0] == gw:
        return "ok"
    ips = []
    for d in dns:
        try:
            ips.append(ipaddress.IPv4Address(d))
        except ValueError:
            continue
    if ips and all(i.is_global for i in ips):
        return "public"
    return "other"


def check(tx: Tx, site_id: Any) -> dict:
    """Check results per network and VPN server; `ok` = the first DNS is the gateway address in that network."""
    from . import gwcfg, inventory, vpn
    from .takeover import _zone_gateway, load_intent

    cfg = get(tx, site_id)
    _gw, d, why = _zone_gateway(tx, site_id)
    out: dict[str, Any] = {"rows": [], "allow_remote": None, "alert": cfg["alert"], "known": False}
    if d is None or why:
        return out
    inv = inventory.load(tx, d["id"], ["dhcp_networks", "fw_filter", "dns"])
    nets = {str(n.get("address")): n for n in inv.get("dhcp_networks") or [] if isinstance(n, dict)}
    fw = {str(r.get("comment")) for r in inv.get("fw_filter") or [] if isinstance(r, dict)}
    dns_cfg = inv.get("dns")
    dns_cfg = (dns_cfg[0] if dns_cfg else {}) if isinstance(dns_cfg, list) else (dns_cfg or {})
    out["known"] = isinstance(inv.get("dhcp_networks"), list)
    if dns_cfg:
        out["allow_remote"] = str(dns_cfg.get("allow-remote-requests")) in ("true", "yes")
    for n in (load_intent(tx, site_id) or {}).get("networks") or []:
        if not n.get("subnet"):
            continue
        try:
            net = ipaddress.IPv4Network(str(n["subnet"]), strict=False)
        except ValueError:
            continue
        gw = str(n.get("gateway") or (net.network_address + 1))
        zone = gwcfg.ZONE_OF.get(str(n.get("purpose") or "lan"), "OTHER")
        dn = nets.get(str(net))
        dns = [x.strip() for x in str((dn or {}).get("dns-server") or "").split(",") if x.strip()]
        res = _classify(dns, gw) if dn is not None else "nodhcp"
        key = f"net:{net}"
        out["rows"].append({"key": key, "kind": "net", "name": str(n.get("name") or ""), "vlan": n.get("vlan_id"),
                            "network": str(net), "gateway": gw, "dns": dns, "result": res,
                            "fw": f"{gwcfg.FW_PREFIX}input sluzby {zone}" in fw if res == "ok" else None,
                            "acked": key in cfg["ack"]})
    for s in tx.fetchall("SELECT id, name, pool::text AS pool, dns, svc_dns, slug FROM vpn_server WHERE site_id = %(s)s ORDER BY created_at",
                         {"s": str(site_id)}):
        gw = vpn.pool_gateway(s["pool"]).split("/")[0]
        dns = [s["dns"]] if s["dns"] else [gw]
        res = _classify(dns, gw)
        key = f"vpn:{s['id']}"
        out["rows"].append({"key": key, "kind": "vpn", "name": s["name"], "network": s["pool"], "gateway": gw, "dns": dns,
                            "result": res, "fw": bool(s["svc_dns"]) if res == "ok" else None, "acked": key in cfg["ack"],
                            "server_id": str(s["id"])})
    return out


def bad(row: dict) -> bool:
    """The network does not see the gateway's records (and it is not a confirmed intent)."""
    return not row["acked"] and (row["result"] in ("public", "other", "none") or row["fw"] is False)


def view(tx: Tx, site_id: Any) -> dict:
    from . import inventory
    from .takeover import _zone_gateway

    cfg = get(tx, site_id)
    _gw, d, why = _zone_gateway(tx, site_id)
    out = {"editable": why is None, "reason": why, "gateway": None, "records": cfg["records"], "manual": None,
           "check": check(tx, site_id)}
    if d is None:
        return out
    out["gateway"] = {"id": str(d["id"]), "name": d["identity"] or d["serial"]}
    rows = inventory.load(tx, d["id"], ["dns_static"]).get("dns_static")
    if isinstance(rows, list):
        out["manual"] = [{"name": r.get("name"), "type": str(r.get("type") or "A").upper(), "value": _cur_value(r),
                          "comment": r.get("comment") or "", "disabled": str(r.get("disabled")) in ("true", "True")}
                         for r in rows if isinstance(r, dict) and str(r.get("comment") or "") != COMMENT
                         and str(r.get("dynamic")) not in ("true", "True")]
    return out


def alerts(tx: Tx) -> list[dict]:
    """DNS mismatch: the site has static records, has not turned alerts off and a network / VPN gets a DNS other than
    the gateway (or the gateway does not accept queries)."""
    out = []
    for p in tx.fetchall("""SELECT p.site_id, p.tenant_id, (g.data->>'device_id') AS device_id FROM site_policy p
                            JOIN site_policy g ON g.site_id = p.site_id AND g.module = 'gateway'
                            WHERE p.module = %(m)s AND jsonb_array_length(coalesce(p.data->'records', '[]'::jsonb)) > 0
                              AND coalesce((p.data->>'alert')::boolean, true)""", {"m": MODULE}):
        if not p["device_id"]:
            continue
        c = check(tx, p["site_id"])
        if not c["known"]:
            continue
        base = {"tenant_id": p["tenant_id"], "device_id": p["device_id"]}
        for r in c["rows"]:
            if not bad(r):
                continue
            what = "VPN " + r["name"] if r["kind"] == "vpn" else f"síť {r['name']}"
            why = ("firewall nepouští DNS na bránu" if r["fw"] is False else
                   f"dostává DNS {', '.join(r['dns']) or '(žádné)'} místo brány {r['gateway']}")
            out.append({**base, "kind": "dns_mismatch", "subject": r["key"], "severity": "warning",
                        "message": f"DNS: {what} – {why}; statické záznamy brány tam nefungují"})
        if c["allow_remote"] is False:
            out.append({**base, "kind": "dns_mismatch", "subject": "remote", "severity": "warning",
                        "message": "DNS: brána nepřijímá dotazy ze sítí (allow-remote-requests=no) – statické záznamy nikdo nevidí"})
    return out
