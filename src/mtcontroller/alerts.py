"""Alert evaluation (worker, every tick) and their life cycle.

Each condition returns a set of active keys (device, kind, subject).
A new key = an opened alert, ongoing = last_seen updated, disappeared = automatic closing. Notifications are sent
on opening and closing (see notify.py); a failed send is retried in the next tick.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from . import health, porthealth, ros_versions
from .db import Database, Tx, operator_scope

log = logging.getLogger("mtc.alerts")

FLAP_LINK_DOWNS = 5        # link drops within 2 hours
CPU_HIGH = 90
MEM_HIGH = 90
BACKUP_STALE_HOURS = 48


@dataclass(frozen=True)
class Active:
    tenant_id: Any
    device_id: Any
    kind: str
    subject: str
    severity: str
    message: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (str(self.device_id), self.kind, self.subject)


def _label(d: dict) -> str:
    return d.get("identity") or d.get("serial") or str(d["id"])


def conditions(tx: Tx) -> list[Active]:
    out: list[Active] = []
    devs = tx.fetchall(
        """SELECT d.id, d.tenant_id, d.serial, d.identity, d.state, d.role::text AS role, d.ros_version, d.last_checkin_at,
                  d.last_status, d.inventory_error, d.inventory_at, d.backup_at, d.adopted_at,
                  (SELECT data FROM device_inventory i WHERE i.device_id = d.id AND i.section = 'resource') AS res
           FROM device d WHERE d.state IN ('adopted', 'offline', 'provisioning')""")
    # deviations from the device's own normal (the same hour over the last 14 days) – only for online devices
    from . import baseline

    labels = {str(d["id"]): _label(d) for d in devs if d["state"] == "adopted"}
    for a in baseline.anomalies(tx):
        if str(a["device_id"]) in labels:
            out.append(Active(a["tenant_id"], a["device_id"], "anomaly", a["metric"], "warning",
                              f"{labels[str(a['device_id'])]}: nezvyklý stav – {a['message']}"))
    for d in devs:
        name = _label(d)
        t, i = d["tenant_id"], d["id"]
        if d["state"] == "offline":
            seen = f"{d['last_checkin_at']:%Y-%m-%d %H:%M} UTC" if d["last_checkin_at"] else "nikdy"
            out.append(Active(t, i, "offline", "", "critical",
                              f"{name}: zařízení je offline (poslední check-in {seen})"))
            continue
        st = d["last_status"] or {}
        if d["state"] == "adopted" and st.get("sstp") != "up" and int(st.get("sstp_down") or 0) >= 3:
            out.append(Active(t, i, "tunnel_down", "", "warning",
                              f"{name}: SSTP tunel neběží (zařízení se hlásí jen přes check-in)"))
        if d["state"] == "adopted" and d["inventory_error"] and "otisk certifikátu" not in d["inventory_error"]:
            out.append(Active(t, i, "rest_unreachable", "", "warning",
                              f"{name}: inventura přes tunel selhává: {d['inventory_error'][:200]}"))
        if d["state"] == "adopted" and d["inventory_error"] and "otisk certifikátu" in d["inventory_error"]:
            out.append(Active(t, i, "rest_pin_mismatch", "", "critical",
                              f"{name}: certifikát REST na zařízení nesouhlasí s uloženým otiskem – možné podvržení"))
        if d["state"] == "adopted":
            from . import inventory as _inv
            from . import packages

            pinv = _inv.load(tx, i, ["packages", "resource", "wifi", "wireless", "wifi_radios"])
            if pinv.get("packages"):
                ws = packages.wifi_status(pinv)
                # report on APs and wherever the fix is clear (a wrong driver on a board that can do better)
                if not ws["ok"] and (d.get("role") == "ap" or ws["fix"]):
                    out.append(Active(t, i, "wifi_package", "", "warning", f"{name}: Wi-Fi ovladač – {ws['problem']}"))
                mism = packages.version_mismatch(pinv)
                if mism:
                    out.append(Active(t, i, "package_version", "", "warning",
                                      f"{name}: balíčky s jinou verzí než RouterOS (budou vypnuté): {', '.join(mism)}"))
        res = d["res"] or {}
        try:
            cpu = int(res.get("cpu-load"))
            if cpu >= CPU_HIGH:
                out.append(Active(t, i, "cpu_high", "", "warning", f"{name}: vytížení CPU {cpu} %"))
        except (TypeError, ValueError):
            pass
        try:
            used = 100 - 100 * int(res.get("free-memory")) / int(res.get("total-memory"))
            if used >= MEM_HIGH:
                out.append(Active(t, i, "memory_high", "", "warning", f"{name}: obsazená paměť {used:.0f} %"))
        except (TypeError, ValueError, ZeroDivisionError):
            pass
        if d["state"] == "adopted" and d["adopted_at"]:
            stale = tx.fetchone(
                f"""SELECT (%(b)s::timestamptz IS NULL AND %(a)s::timestamptz < now() - interval '{BACKUP_STALE_HOURS} hours')
                       OR %(b)s::timestamptz < now() - interval '{BACKUP_STALE_HOURS} hours' AS stale""",
                {"b": d["backup_at"], "a": d["adopted_at"]})["stale"]
            if stale:
                out.append(Active(t, i, "backup_stale", "", "warning",
                                  f"{name}: záloha konfigurace starší než {BACKUP_STALE_HOURS} h"))
        for issue in ros_versions.issues_for(d["ros_version"] or ""):
            if issue.severity == "critical":
                out.append(Active(t, i, "ros_issue", issue.first, "warning",
                                  f"{name}: RouterOS {d['ros_version']} – {issue.text}"))

    for r in tx.fetchall(
            f"""SELECT h.tenant_id, h.device_id, h.name, sum(h.link_downs) AS downs,
                       d.identity, d.serial, d.id
                FROM interface_hourly h JOIN device d ON d.id = h.device_id
                WHERE h.hour > now() - interval '2 hours' AND d.state = 'adopted'
                GROUP BY h.tenant_id, h.device_id, h.name, d.identity, d.serial, d.id
                HAVING sum(h.link_downs) >= {FLAP_LINK_DOWNS}"""):
        out.append(Active(r["tenant_id"], r["device_id"], "port_flapping", r["name"], "warning",
                          f"{_label(r)}: port {r['name']} – {r['downs']} výpadků linky za 2 h"))
    # wireless links: outage and degradation against the link's own normal
    from . import wlink

    for r in wlink.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # third-party devices (airOS): outage, link drop, signal below expectation, channel overlap
    from . import extdev

    for r in extdev.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # STP mismatch between site switches: protocol, MSTP region and revision, port cost method
    from . import stp

    for r in stp.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # clients of watched groups that stopped responding
    from . import groups

    for r in groups.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # findings from traffic: scanning, password guessing, group rules, unusual volume
    from . import flowwatch

    for r in flowwatch.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # VPN clients: suspected key misuse, expiring validity, unused keys, full pool, silent server
    from . import vpnwatch

    for r in vpnwatch.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # point-to-multipoint: a client dropped from the transmitter, a client at another AP
    from . import ptmp

    for r in ptmp.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # WireGuard between sites: link down / running over the backup path
    from . import s2s

    for r in s2s.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # IPsec: tunnel down / partly down, certificates expiring
    from . import ipsec

    for r in ipsec.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # static DNS records: a network / VPN that does not get the gateway DNS (records do not work there)
    from . import dnsrec

    for r in dnsrec.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # busy port: link utilization above the site threshold for longer than N minutes (Traffic monitoring)
    from . import portstats

    for r in portstats.util_alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["text"]))
    # newly appeared unmanaged switches (something branching the network without the admin knowing)
    from . import unmanaged

    for r in unmanaged.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # MAC flapping between ports and a suspected loop
    from . import timemachine

    for r in timemachine.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["subject"], r["severity"], r["message"]))
    # port error rate (ratio of errors to frames, error kind) and SFP optical power drop
    names = {str(d["id"]): _label(d) for d in devs}
    for r in porthealth.alerts(tx):
        out.append(Active(r["tenant_id"], r["device_id"], r["kind"], r["port"], r["severity"],
                          f"{names.get(str(r['device_id']), '?')}: {r['message']}"))
    for r in tx.fetchall(
            """SELECT DISTINCT ON (a.target) a.tenant_id, substr(a.target, 8)::uuid AS device_id, a.action, a.after,
                      d.identity, d.serial, d.id
               FROM audit_log a JOIN device d ON d.id = substr(a.target, 8)::uuid
               WHERE a.action IN ('device.config_changed', 'device.cert_changed')
                 AND a.target LIKE 'device:%' AND a.at > now() - interval '24 hours'
               ORDER BY a.target, a.id DESC"""):
        if r["action"] == "device.cert_changed":
            out.append(Active(r["tenant_id"], r["device_id"], "cert_changed", "", "critical",
                              f"{_label(r)}: zařízení hlásí jiný certifikát REST než při adopci"))
        elif not (r["after"] or {}).get("by_controller"):
            out.append(Active(r["tenant_id"], r["device_id"], "config_drift", "", "info",
                              f"{_label(r)}: konfigurace změněna mimo controller (viz zálohy)"))
    # safe changes: reverted (24 h) and unconfirmed after the deadline
    for r in tx.fetchall(
            """SELECT p.tenant_id, p.device_id, p.id AS plan_id, p.summary, p.status::text AS status, p.guard,
                      d.identity, d.serial, d.id
               FROM config_plan p JOIN device d ON d.id = p.device_id
               WHERE (p.status = 'rolled_back' AND p.finished_at > now() - interval '24 hours')
                  OR (p.status = 'confirming' AND p.confirm_deadline < now() - interval '10 minutes')"""):
        if r["status"] == "rolled_back":
            from . import guard

            why = guard.note(r["guard"])
            out.append(Active(r["tenant_id"], r["device_id"], "change_rolled_back", str(r["plan_id"]), "warning",
                              f"{_label(r)}: změna „{r['summary']}“ se nepotvrdila a zařízení ji samo vrátilo"
                              + (f" – {why}" if why else "")))
        else:
            out.append(Active(r["tenant_id"], r["device_id"], "change_unconfirmed", str(r["plan_id"]), "warning",
                              f"{_label(r)}: změna „{r['summary']}“ čeká na potvrzení po termínu – zařízení se neozývá"))
    # a change confirmed by the device that did not take effect in the configuration (check after a full inventory, planverify)
    for r in tx.fetchall(
            """SELECT p.tenant_id, p.device_id, p.id AS plan_id, p.summary, d.identity, d.serial, d.id
               FROM config_plan p JOIN device d ON d.id = p.device_id
               WHERE p.verify_status = 'failed' AND p.status = 'applied' AND p.verify_at > now() - interval '7 days'"""):
        out.append(Active(r["tenant_id"], r["device_id"], "change_not_applied", str(r["plan_id"]), "warning",
                          f"{_label(r)}: změna „{r['summary']}“ se podle kontroly v konfiguraci neprojevila"))
    # DHCP pools and NTP: only devices that have a DHCP server / NTP client
    for r in tx.fetchall(
            """SELECT d.id, d.tenant_id, d.identity, d.serial, s.flow_watch,
                      jsonb_object_agg(i.section, i.data) AS inv
               FROM device d JOIN device_inventory i ON i.device_id = d.id LEFT JOIN site s ON s.id = d.site_id
               WHERE d.state = 'adopted'
                 AND i.section IN ('dhcp_usage', 'ntp_client', 'resource', 'hardening')
               GROUP BY d.id, d.tenant_id, d.identity, d.serial, s.flow_watch"""):
        inv = r["inv"] or {}
        # the pool fill threshold is set per site (Settings → Alerts → Monitoring), default health.POOL_FULL_PCT
        pool = flowwatch.settings(r["flow_watch"])
        for p in inv.get("dhcp_usage") or [] if pool["pool_full"] else []:
            if p["pct"] >= pool["pool_full_pct"]:
                out.append(Active(r["tenant_id"], r["id"], "dhcp_pool_full", str(p["server"]), "warning",
                                  f"{_label(r)}: DHCP {p['server']} – pool {p['pool']} zaplněn na {p['pct']} % "
                                  f"({p['used']}/{p['size']})"))
        for f in inv.get("hardening") or []:
            if isinstance(f, dict) and f.get("severity") == "critical":
                out.append(Active(r["tenant_id"], r["id"], "security_exposed", str(f.get("code") or ""), "critical",
                                  f"{_label(r)}: {f.get('text')}"))
        st = health.ntp_unsynced(inv)
        if st:
            out.append(Active(r["tenant_id"], r["id"], "ntp_unsynced", "", "warning",
                              f"{_label(r)}: hodiny nejsou synchronizované přes NTP (stav {st})"))
    for r in tx.fetchall(
            """SELECT i.tenant_id, i.device_id, e->>'name' AS name, e->>'rate' AS rate, d.identity, d.serial, d.id
               FROM device_inventory i JOIN device d ON d.id = i.device_id,
                    jsonb_array_elements(CASE WHEN jsonb_typeof(i.data) = 'array' THEN i.data ELSE '[]'::jsonb END) e
               WHERE i.section = 'ethernet_monitor' AND d.state = 'adopted'
                 AND e->>'status' = 'link-ok' AND e->>'full-duplex' = 'false'"""):
        out.append(Active(r["tenant_id"], r["device_id"], "port_half_duplex", r["name"], "warning",
                          f"{_label(r)}: port {r['name']} běží v half-duplexu ({r['rate'] or '?'}) – "
                          "nesoulad autonegociace s protistranou?"))
    # VLAN settings contradictions (port pvid against the VLAN table on the bridge…) – also for monitored devices
    for r in tx.fetchall(
            """SELECT i.tenant_id, i.device_id, e->>'code' AS code, e->>'text' AS text, e->>'object' AS object,
                      d.identity, d.serial, d.id
               FROM device_inventory i JOIN device d ON d.id = i.device_id,
                    jsonb_array_elements(CASE WHEN jsonb_typeof(i.data) = 'array' THEN i.data ELSE '[]'::jsonb END) e
               WHERE i.section = 'vlan_check' AND d.state = 'adopted'"""):
        out.append(Active(r["tenant_id"], r["device_id"], "vlan_conflict", f"{r['object']} {r['code']}"[:200],
                          "warning" if r["code"] == "untagged_multiple" else "critical",
                          f"{_label(r)}: {r['object']}: {r['text'][0].lower() + r['text'][1:]}"))
    # foreign DHCP server: /ip dhcp-server alert reports unknown-server
    for r in tx.fetchall(
            """SELECT i.tenant_id, i.device_id, e->>'interface' AS iface, e->>'unknown-server' AS srv,
                      d.identity, d.serial, d.id
               FROM device_inventory i JOIN device d ON d.id = i.device_id,
                    jsonb_array_elements(CASE WHEN jsonb_typeof(i.data) = 'array' THEN i.data ELSE '[]'::jsonb END) e
               WHERE i.section = 'dhcp_alerts' AND d.state = 'adopted'
                 AND coalesce(e->>'unknown-server', '') <> ''"""):
        out.append(Active(r["tenant_id"], r["device_id"], "rogue_dhcp", r["iface"] or "", "critical",
                          f"{_label(r)}: na {r['iface']} odpovídá cizí DHCP server {r['srv']} – "
                          "najdi ho v Klientech podle MAC a zapni DHCP snooping"))
    # rogue AP: a foreign BSSID broadcasts the site SSID (AP scan) until the admin marks it as known
    for r in tx.fetchall(
            """SELECT b.tenant_id, b.seen_by AS device_id, b.bssid, b.ssid, b.signal, d.identity, d.serial, d.id
               FROM wifi_bss b JOIN device d ON d.id = b.seen_by
               WHERE b.kind = 'rogue' AND NOT b.acknowledged AND b.last_seen > now() - interval '2 days'"""):
        out.append(Active(r["tenant_id"], r["device_id"], "rogue_ap", r["bssid"], "critical",
                          f"{_label(r)}: cizí AP {r['bssid']} vysílá naše SSID „{r['ssid']}“"
                          + (f" ({r['signal']} dBm)" if r["signal"] is not None else "")
                          + " – podvržená síť? Najdi ho, nebo ho v Wi-Fi označ jako známé"))
    # loop protect blocked a port = there is a loop on the port (RouterOS temporarily disables the port)
    for r in tx.fetchall(
            """SELECT i.tenant_id, i.device_id, e->>'name' AS name, d.identity, d.serial, d.id
               FROM device_inventory i JOIN device d ON d.id = i.device_id,
                    jsonb_array_elements(CASE WHEN jsonb_typeof(i.data) = 'array' THEN i.data ELSE '[]'::jsonb END) e
               WHERE i.section = 'ethernet' AND d.state = 'adopted'
                 AND e->>'loop-protect-status' = 'disable'"""):
        out.append(Active(r["tenant_id"], r["device_id"], "port_loop", r["name"], "critical",
                          f"{_label(r)}: loop protect vypnul port {r['name']} – v síti za portem je smyčka"))
    for r in tx.fetchall(
            """SELECT DISTINCT ON (c.device_id) c.tenant_id, c.device_id, c.status::text AS status,
                      c.params->>'version' AS target, c.finished_at < now() - interval '15 minutes' AS grace_over,
                      d.ros_version, d.identity, d.serial, d.id
               FROM device_command c JOIN device d ON d.id = c.device_id
               WHERE c.kind = 'upgrade' AND c.status IN ('done', 'failed')
                 AND c.finished_at > now() - interval '7 days'
               ORDER BY c.device_id, c.id DESC"""):
        if r["status"] == "failed":
            out.append(Active(r["tenant_id"], r["device_id"], "upgrade_failed", r["target"] or "", "warning",
                              f"{_label(r)}: aktualizace na {r['target']} se nespustila (verze není v kanálu zařízení?)"))
        elif (ros_versions.parse(r["ros_version"] or "") != ros_versions.parse(r["target"] or "")
              and r["grace_over"]):
            out.append(Active(r["tenant_id"], r["device_id"], "upgrade_failed", r["target"] or "", "warning",
                              f"{_label(r)}: po aktualizaci na {r['target']} hlásí verzi {r['ros_version']}"
                              " – stažení nebo instalace selhaly (místo na disku? /log)"))
    return out


def reconcile(db: Database) -> tuple[list[dict], list[dict]]:
    """Opens new, updates ongoing and closes disappeared alerts.
    Returns (opened, closed) for notifications."""
    opened, closed = [], []
    with operator_scope(db) as tx:
        from . import restartwin

        active = {a.key: a for a in conditions(tx)}
        existing = {(str(r["device_id"]), r["kind"], r["subject"]): r for r in tx.fetchall(
            "SELECT id, device_id, kind, subject FROM alert WHERE resolved_at IS NULL")}
        # a restart the controller itself ordered (update, reboot): what follows from it is not news – such alerts are
        # not opened while the window lasts (a device that stays down gets its alert when the window ends)
        quiet = restartwin.quiet_devices(tx)
        if quiet:
            active = {k: a for k, a in active.items()
                      if k in existing or not (a.kind in restartwin.QUIET_ALERTS and str(a.device_id) in quiet)}
        for key, a in active.items():
            if key in existing:
                tx.execute("UPDATE alert SET last_seen_at = now(), message = %(m)s, severity = %(s)s WHERE id = %(i)s",
                           {"m": a.message, "s": a.severity, "i": existing[key]["id"]})
            else:
                row = tx.fetchone(
                    """INSERT INTO alert (tenant_id, device_id, kind, subject, severity, message)
                       VALUES (%(t)s, %(d)s, %(k)s, %(sub)s, %(s)s, %(m)s) RETURNING id""",
                    {"t": str(a.tenant_id), "d": str(a.device_id), "k": a.kind, "sub": a.subject,
                     "s": a.severity, "m": a.message})
                opened.append({"id": row["id"], **a.__dict__})
        for key, r in existing.items():
            if key not in active:
                tx.execute("UPDATE alert SET resolved_at = now() WHERE id = %(i)s", {"i": r["id"]})
                closed.append({"id": r["id"]})
    return opened, closed
