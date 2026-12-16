"""VPN clients – connection history, key misuse detection and configuration replacement (worker, every tick).

Source: the gateway inventory `wg_peers` (last handshake, from where, transfer) and the gateway log
(`mtc-vpn: dve mista …` from the `mtc-vpn-watch` script, if the gateway sends syslog). Nothing is written to the
gateway from here except the reaction to a suspicion (plan "disable key" for servers with the disable reaction) and
removing a replaced configuration.

Suspicions (`vpn_client.flag_*`):
- two_places – the key bounces between two addresses (original and a copy of the configuration),
- new_country – a country the client never connected from (means nothing by itself – a holiday),
- dormant – a key unused for 60+ days and suddenly from elsewhere,
- hours – connection outside the client's usual time,
- traffic – a finding from traffic (scanning, password guessing) from the client's address.
WireGuard cannot tell a copy from the original; when the original is not running, the copy looks like it – these
are only signs.
"""
from __future__ import annotations

import datetime as dt
import logging
import re
from typing import Any
from zoneinfo import ZoneInfo

from . import geoip, inventory, regional
from .db import Database, Tx, operator_scope, tenant_scope
from .services import ServiceError, audit

log = logging.getLogger("mtc.vpnwatch")

ACTIVE_S = 180            # a handshake younger than 3 min = the client is connected now
SESSION_GAP = dt.timedelta(minutes=10)
DORMANT = dt.timedelta(days=60)
REPLACE_MAX = dt.timedelta(days=7)
KEEP_DAYS = 90
FLAG_TEXT = {
    "two_places": "klíč se přetahuje mezi dvěma adresami – kopie konfigurace?",
    "new_country": "připojení ze země, odkud klient nikdy nebyl",
    "dormant": "klíč dlouho nepoužitý a najednou odjinud",
    "hours": "připojení mimo obvyklou dobu",
    "traffic": "z adresy klienta neobvyklý provoz (skenování / hádání hesel)",
}
_DUR = re.compile(r"(\d+)([wdhms])")


def secs(v: Any) -> int | None:
    if not v:
        return None
    n = sum(int(a) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[u] for a, u in _DUR.findall(str(v)))
    return n or None


def _int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def outside_hours(hours: dict | None, at: dt.datetime) -> bool:
    if not hours:
        return False
    try:
        loc = at.astimezone(ZoneInfo(regional.timezone()))
    except Exception:  # noqa: BLE001 – unknown time zone: rather UTC than a crash
        loc = at
    day = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")[loc.weekday()]
    hm = f"{loc:%H:%M}"
    return day not in hours.get("days", []) or not hours.get("from", "00:00") <= hm < hours.get("to", "24:00")


def _flag(tx: Tx, c: dict, kind: str, detail: str, now: dt.datetime) -> bool:
    """Records a suspicion; returns True when it is new (not the same within the last hour)."""
    if c.get("flag_kind") == kind and c.get("flag_at") and c["flag_at"] > now - dt.timedelta(hours=1):
        return False
    text = (FLAG_TEXT[kind] + (f" ({detail})" if detail else ""))[:300]
    tx.execute("UPDATE vpn_client SET flag_kind = %(k)s, flag_text = %(t)s, flag_at = %(a)s WHERE id = %(i)s",
               {"k": kind, "t": text, "a": now, "i": str(c["id"])})
    audit(tx, "vpn.misuse_flag", tenant_id=c["tenant_id"], target=f"site:{c['site_id']}",
          after={"client": str(c["id"]), "person": c["person"], "device": c["device"], "kind": kind, "text": text})
    c["flag_kind"], c["flag_at"] = kind, now
    return True


def _new_session(tx: Tx, c: dict, ep: str | None, at: dt.datetime, rx: int, txb: int, now: dt.datetime) -> str | None:
    """New connection: write to the history and evaluate misuse signs. Returns the suspicion kind, or None."""
    geo = geoip.lookup(tx, [ep]).get(ep, {}) if ep else {}
    cc, asn = geo.get("cc"), geo.get("asn")
    prev = tx.fetchall("""SELECT host(endpoint) AS ep, cc, asn, started_at, last_seen FROM vpn_session
                          WHERE client_id = %(c)s AND started_at > %(f)s ORDER BY started_at DESC""",
                       {"c": str(c["id"]), "f": now - dt.timedelta(days=180)})
    kind, detail = None, ""
    recent = [p for p in prev if p["started_at"] > now - SESSION_GAP]
    if ep and len(recent) >= 2 and len({p["ep"] for p in recent} | {ep}) >= 2:
        kind, detail = "two_places", ", ".join(sorted({p["ep"] for p in recent if p["ep"]} | {ep}))[:120]
    elif cc and prev and cc not in {p["cc"] for p in prev if p["cc"]}:
        kind, detail = "new_country", cc
    elif prev and prev[0]["last_seen"] < now - DORMANT and (cc, asn) != (prev[0]["cc"], prev[0]["asn"]):
        kind, detail = "dormant", f"naposledy {prev[0]['last_seen']:%Y-%m-%d}"
    elif outside_hours(c.get("hours"), at):
        kind, detail = "hours", f"{at.astimezone(ZoneInfo(regional.timezone())):%a %H:%M}"
    tx.execute("""INSERT INTO vpn_session (tenant_id, client_id, started_at, last_seen, endpoint, cc, asn, rx0, tx0, rx, tx, flag)
                  VALUES (%(t)s, %(c)s, %(a)s, %(a)s, %(e)s, %(cc)s, %(asn)s, %(rx)s, %(tx)s, %(rx)s, %(tx)s, %(f)s)""",
               {"t": str(c["tenant_id"]), "c": str(c["id"]), "a": at, "e": ep, "cc": cc, "asn": (asn or "")[:120] or None,
                "rx": rx, "tx": txb, "f": kind})
    if kind and _flag(tx, c, kind, detail, now):
        return kind
    return None


def _gateways(tx: Tx) -> list[dict]:
    return tx.fetchall(
        """SELECT DISTINCT s.site_id, s.tenant_id, (p.data->>'device_id')::uuid AS device_id, d.inventory_at
           FROM vpn_server s JOIN site_policy p ON p.site_id = s.site_id AND p.module = 'gateway'
           JOIN device d ON d.id = (p.data->>'device_id')::uuid
           WHERE d.state = 'adopted' AND d.managed_at IS NOT NULL""")


def tick(db: Database, settings: Any, box: Any, now: dt.datetime | None = None) -> int:
    """Walks gateways with VPN. Returns the number of new suspicions."""
    from . import vpn

    now = now or dt.datetime.now(dt.timezone.utc)
    reactions: list[tuple[Any, Any, Any, str]] = []      # (tenant, site, client, reason) – disable the key
    replaced: list[tuple[Any, Any, Any]] = []
    flagged = 0
    with operator_scope(db) as tx:
        tx.execute("DELETE FROM vpn_session WHERE started_at < now() - make_interval(days => %(d)s)", {"d": KEEP_DAYS})
        for g in _gateways(tx):
            inv = inventory.load(tx, g["device_id"], ["wg_peers"])
            peers = {str(p.get("comment")): p for p in inv.get("wg_peers") or [] if isinstance(p, dict)}
            inv_at = g["inventory_at"] or now
            clients = tx.fetchall(
                """SELECT c.id, c.tenant_id, c.person, c.device, host(c.address) AS address, c.hours, c.replaces,
                          c.flag_kind, c.flag_at, c.disabled_at, c.created_at, s.site_id, s.on_misuse
                   FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id
                   WHERE s.site_id = %(s)s AND c.state = 'active'""", {"s": str(g["site_id"])})
            logs = {m.group(1) for r in tx.fetchall(
                """SELECT message FROM device_log WHERE device_id = %(d)s AND at > now() - make_interval(mins => 15)
                   AND message LIKE 'mtc-vpn: dve mista %%'""", {"d": str(g["device_id"])})
                    for m in [re.match(r"mtc-vpn: dve mista ([0-9a-f]{32})", r["message"])] if m}
            findings = {str(r["client"]): r["kind"] for r in tx.fetchall(
                """SELECT host(client) AS client, kind FROM flow_finding WHERE site_id = %(s)s
                   AND last_at > now() - make_interval(hours => 1)""", {"s": str(g["site_id"])})}
            for c in clients:
                hexid = str(c["id"]).replace("-", "")
                kind = None
                p = peers.get(vpn.peer_comment(c["id"]))
                hs = secs((p or {}).get("last-handshake"))
                if p is not None and hs is not None and hs <= ACTIVE_S:
                    at = inv_at - dt.timedelta(seconds=hs)
                    ep = str(p.get("current-endpoint-address") or "") or None
                    rx, txb = _int(p.get("rx")), _int(p.get("tx"))
                    last = tx.fetchone("""SELECT id, host(endpoint) AS ep, last_seen, rx0, tx0 FROM vpn_session
                                          WHERE client_id = %(c)s ORDER BY started_at DESC LIMIT 1""", {"c": str(c["id"])})
                    if last and last["ep"] == ep and last["last_seen"] >= at - SESSION_GAP and rx >= last["rx0"]:
                        tx.execute("UPDATE vpn_session SET last_seen = greatest(last_seen, %(a)s), rx = %(rx)s, tx = %(tx)s "
                                   "WHERE id = %(i)s", {"a": at, "rx": rx, "tx": txb, "i": last["id"]})
                    else:
                        kind = _new_session(tx, c, ep, at, rx, txb, now)
                if hexid in logs and _flag(tx, c, "two_places", "hlášeno branou", now):
                    kind = "two_places"
                if c["address"] in findings and _flag(tx, c, "traffic", findings[c["address"]], now):
                    kind = "traffic"
                if kind:
                    flagged += 1
                    if c["on_misuse"] == "disable" and not c["disabled_at"]:
                        reactions.append((c["tenant_id"], c["site_id"], c["id"], FLAG_TEXT[kind]))
                # replaced configuration: the old client goes once the new one connects (at most 7 days)
                if c["replaces"]:
                    used = tx.fetchone("SELECT 1 FROM vpn_session WHERE client_id = %(c)s LIMIT 1", {"c": str(c["id"])})
                    if used or c["created_at"] < now - REPLACE_MAX:
                        replaced.append((c["tenant_id"], c["site_id"], c["replaces"]))
                        tx.execute("UPDATE vpn_client SET replaces = NULL WHERE id = %(i)s", {"i": str(c["id"])})
    for tenant_id, site_id, client_id, why in reactions:
        _apply(db, settings, box, tenant_id, site_id,
               lambda tx, d: vpn._set_enabled(tx, tenant_id, site_id, d, client_id, False, None, None, why))
    for tenant_id, site_id, old in replaced:
        def rv(tx, d, old=old, site_id=site_id, tenant_id=tenant_id):
            if not tx.fetchone("SELECT 1 FROM vpn_client WHERE id = %(i)s AND state = 'active'", {"i": str(old)}):
                return None
            return vpn._revoke(tx, tenant_id, site_id, d, [old], None, None, "nahrazen novou konfigurací")
        _apply(db, settings, box, tenant_id, site_id, rv)
    # regular key rotation (a client option): a link by e-mail
    try:
        vpn.rotate_due(db, settings, box)
    except Exception as e:  # noqa: BLE001 – key rotation must not stop the watching
        log.warning("vpn: key exchange failed: %s", e)
    return flagged


def _apply(db: Database, settings: Any, box: Any, tenant_id: Any, site_id: Any, make) -> None:
    """A plan from the controller (without a user), approved and sent right away."""
    from . import vpn
    from .plans import approve_plan
    from .services import kick_for_command

    try:
        with tenant_scope(db, tenant_id) as tx:
            d = vpn.gateway_of(tx, site_id)
            res = make(tx, d)
        if res:
            cid = approve_plan(db, settings, tenant_id, res["plan_id"], None)
            kick_for_command(db, settings, box, tenant_id, cid)
    except ServiceError as e:
        log.warning("vpn: could not send the response (%s): %s", site_id, e)


def alerts(tx: Tx) -> list[dict]:
    """VPN alerts on the site gateway: suspicion, expiring validity, a client not connected for long, full pool,
    a server without a single connection."""
    out = []
    gws = {str(g["site_id"]): g for g in _gateways(tx)}
    for r in tx.fetchall(
            """SELECT c.id, c.person, c.device, c.flag_text, c.flag_at, c.expires_at, c.created_at, s.site_id, s.tenant_id,
                      (c.expires_at BETWEEN now() AND now() + interval '3 days') AS expiring,
                      (SELECT max(last_seen) FROM vpn_session x WHERE x.client_id = c.id) AS seen
               FROM vpn_client c JOIN vpn_server s ON s.id = c.server_id WHERE c.state = 'active'"""):
        g = gws.get(str(r["site_id"]))
        if not g:
            continue
        who = r["person"] + (f" · {r['device']}" if r["device"] else "")
        base = {"tenant_id": r["tenant_id"], "device_id": g["device_id"]}
        if r["flag_at"] and r["flag_at"] > dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1):
            out.append({**base, "kind": "vpn_misuse", "subject": str(r["id"]), "severity": "critical",
                        "message": f"VPN {who}: podezření na zneužití klíče – {r['flag_text']}"})
        if r["expiring"]:
            out.append({**base, "kind": "vpn_expiring", "subject": str(r["id"]), "severity": "info",
                        "message": f"VPN {who}: platnost končí {r['expires_at']:%Y-%m-%d}"})
        idle_since = r["seen"] or r["created_at"]
        if idle_since < dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=90):
            out.append({**base, "kind": "vpn_idle", "subject": str(r["id"]), "severity": "info",
                        "message": f"VPN {who}: 90 dní nepřipojen – zvaž zrušení klíče"})
    # invitations: pending key rotation (the code is with the admin), unsent e-mail
    for r in tx.fetchall(
            """SELECT i.id, i.person, i.device, i.auto, i.mail_error, i.email, s.site_id
               FROM vpn_invite i JOIN vpn_server s ON s.id = i.server_id
               WHERE i.used_at IS NULL AND i.cancelled_at IS NULL AND i.valid_until > now()
                 AND (i.auto OR i.mail_error IS NOT NULL)"""):
        g = gws.get(str(r["site_id"]))
        if not g:
            continue
        who = r["person"] + (f" · {r['device']}" if r["device"] else "")
        base = {"tenant_id": g["tenant_id"], "device_id": g["device_id"]}
        if r["mail_error"]:
            out.append({**base, "kind": "vpn_mail", "subject": str(r["id"]), "severity": "warning",
                        "message": f"VPN {who}: odkaz se nepodařilo poslat na {r['email']} – {r['mail_error']}"})
        elif r["auto"]:
            out.append({**base, "kind": "vpn_rotate", "subject": str(r["id"]), "severity": "info",
                        "message": f"VPN {who}: výměna klíče – odkaz odešel e-mailem, ověřovací kód mu řekni "
                                   "(Nastavení → VPN → Odeslané odkazy)"})
    for r in tx.fetchall(
            """SELECT s.id, s.name, s.site_id, s.tenant_id, s.pool::text AS pool, s.created_at,
                      (SELECT count(*) FROM vpn_client c WHERE c.server_id = s.id AND c.state = 'active') AS n,
                      (SELECT max(x.last_seen) FROM vpn_session x JOIN vpn_client c ON c.id = x.client_id
                       WHERE c.server_id = s.id) AS seen
               FROM vpn_server s"""):
        g = gws.get(str(r["site_id"]))
        if not g:
            continue
        base = {"tenant_id": r["tenant_id"], "device_id": g["device_id"]}
        import ipaddress

        size = ipaddress.IPv4Network(r["pool"]).num_addresses - 3
        if size > 0 and r["n"] >= 0.9 * size:
            out.append({**base, "kind": "vpn_pool_full", "subject": str(r["id"]), "severity": "warning",
                        "message": f"VPN {r['name']}: pool {r['pool']} skoro plný ({r['n']} z {size})"})
        week = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)
        if r["n"] and r["created_at"] < week and (r["seen"] is None or r["seen"] < week):
            out.append({**base, "kind": "vpn_silent", "subject": str(r["id"]), "severity": "warning",
                        "message": f"VPN {r['name']}: 7 dní žádné spojení – port zavřený u poskytovatele, CGNAT, "
                                   "nebo adresa pro připojení ukazuje jinam?"})
    return out
