import hashlib
import hmac
import json
import tempfile
from pathlib import Path

from helpers import AsgiClient, drop_db
from test_flow import _login
from test_modules import _adopted, _env

from mtcontroller import alerts, backup, inventory, notify, services
from mtcontroller.config import NotifyTarget, Settings
from mtcontroller.db import operator_scope, tenant_scope


def _kinds(db):
    with operator_scope(db) as tx:
        return {(r["kind"], r["subject"]) for r in tx.fetchall("SELECT kind, subject FROM alert WHERE resolved_at IS NULL")}


def test_alert_lifecycle_and_api():
    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        a = _adopted(db, box, tid, sid, "A1", "10.200.1.1", "gw")
        b = _adopted(db, box, tid, sid, "B1", "10.200.1.2", "sw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline' WHERE id = %(d)s", {"d": b})
            tx.execute("""UPDATE device SET last_status = '{"sstp": "down", "sstp_down": 4}', backup_at = now(),
                          adopted_at = now() WHERE id = %(d)s""", {"d": a})
            tx.execute(
                """INSERT INTO interface_hourly (tenant_id, device_id, hour, name, link_downs, rx_errors, samples)
                   VALUES (%(t)s, %(d)s, date_trunc('hour', now()), 'ether3', 7, 500, 12)""", {"t": tid, "d": a})
            tx.execute("""INSERT INTO port_error_hourly (tenant_id, device_id, name, hour, generic)
                          VALUES (%(t)s, %(d)s, 'ether3', date_trunc('hour', now()), 500)""", {"t": tid, "d": a})
        inventory.store(db, tid, a, {"resource": {"cpu-load": "97", "free-memory": "50", "total-memory": "1000",
                                                  "version": "7.24.2 (stable)"}}, [])
        backup.store(db, box, tid, a, "# x by RouterOS 7.24\n/system identity set name=a\n")
        backup.store(db, box, tid, a, "# y by RouterOS 7.24\n/system identity set name=hacked\n")

        opened, closed = alerts.reconcile(db)
        k = _kinds(db)
        assert ("offline", "") in k and ("tunnel_down", "") in k and ("cpu_high", "") in k
        assert ("memory_high", "") in k and ("port_flapping", "ether3") in k and ("port_errors", "ether3") in k
        assert ("config_drift", "") in k and ("ros_issue", "7.24") in k
        assert len(opened) == len(k) and not closed

        # a second evaluation opens nothing new
        opened2, closed2 = alerts.reconcile(db)
        assert not opened2 and not closed2

        # the condition disappears → the alert closes
        inventory.store(db, tid, a, {"resource": {"cpu-load": "5", "free-memory": "900", "total-memory": "1000",
                                                  "version": "7.24.5 (stable)"}}, [])
        _, closed3 = alerts.reconcile(db)
        k = _kinds(db)
        assert ("cpu_high", "") not in k and ("memory_high", "") not in k and ("ros_issue", "7.24") not in k
        assert len(closed3) == 3

        # API: list and acknowledgement; tenant B sees nothing
        c = _login(app)
        lst = c.get(f"/api/admin/tenants/{tid}/alerts").json()
        assert lst[0]["severity"] == "critical" and lst[0]["kind"] == "offline"
        assert c.post(f"/api/admin/tenants/{tid}/alerts/{lst[0]['id']}/ack").status_code == 200
        assert c.post(f"/api/admin/tenants/{tid}/alerts/{lst[0]['id']}/ack").status_code == 404
        other = services.create_tenant(db, settings, "Jiná firma")
        assert c.get(f"/api/admin/tenants/{other['id']}/alerts").json() == []
        det = c.get(f"/api/admin/tenants/{tid}/devices/{a}").json()
        assert {x["kind"] for x in det["alerts"]} >= {"tunnel_down", "port_flapping"}
    finally:
        drop_db(name)


def _talk_target(tmp: Path) -> NotifyTarget:
    sec = tmp / "talk.secret"
    sec.write_text("bot-secret-1234567890\n")
    return NotifyTarget(name="talk", kind="nextcloud_talk",
                        url="https://cloud.test/ocs/v2.php/apps/spreed/api/v1/bot/abc/message",
                        secret_file=sec, min_severity="warning")


def test_talk_signature():
    t = _talk_target(Path(tempfile.mkdtemp()))
    sent = []
    notify.send(t, {"id": 1, "tenant_id": "x", "severity": "critical", "message": "gw: offline"}, False,
                post=lambda url, body, headers: sent.append((url, body, headers)))
    url, body, headers = sent[0]
    msg = json.loads(body)["message"]
    assert "gw: offline" in msg and headers["OCS-APIRequest"] == "true"
    expect = hmac.new(b"bot-secret-1234567890", (headers["X-Nextcloud-Talk-Bot-Random"] + msg).encode(),
                      hashlib.sha256).hexdigest()
    assert headers["X-Nextcloud-Talk-Bot-Signature"] == expect


def test_json_webhook_signature():
    tmp = Path(tempfile.mkdtemp())
    (tmp / "s").write_text("tajne")
    t = NotifyTarget(name="w", kind="json", url="https://hook.test/x", secret_file=tmp / "s")
    sent = []
    notify.send(t, {"id": 2, "tenant_id": "x", "severity": "warning", "message": "m"}, True,
                post=lambda url, body, headers: sent.append((body, headers)))
    body, headers = sent[0]
    assert headers["X-MTC-Signature"] == "sha256=" + hmac.new(b"tajne", body, hashlib.sha256).hexdigest()
    assert json.loads(body)["resolved"] is True


def test_deliver_retries_and_filters():
    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        a = _adopted(db, box, tid, sid, "A1", "10.200.1.1", "gw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline' WHERE id = %(d)s", {"d": a})
        alerts.reconcile(db)
        st = Settings.model_validate({**settings.model_dump(), "notify": [_talk_target(Path(tempfile.mkdtemp())).model_dump()]})
        calls = []

        def fail(url, body, headers):
            calls.append(1)
            raise ConnectionError("down")

        assert notify.deliver(db, st, post=fail) == 0
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT notify_attempts FROM alert")["notify_attempts"] == 1
        ok = []
        assert notify.deliver(db, st, post=lambda u, b, h: ok.append(json.loads(b)["message"])) == 1
        assert notify.deliver(db, st, post=lambda u, b, h: ok.append("dup")) == 0  # already sent
        # closing → resolution notification
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'adopted' WHERE id = %(d)s", {"d": a})
        alerts.reconcile(db)
        notify.deliver(db, st, post=lambda u, b, h: ok.append(json.loads(b)["message"]))
        assert ok[0].startswith("🔴") and ok[-1].startswith("✅")
    finally:
        drop_db(name)


def test_half_duplex_alert():
    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        inv = {"ethernet_monitor": [{"name": "ether5", "status": "link-ok", "rate": "100Mbps", "full-duplex": "false"},
                                    {"name": "ether6", "status": "no-link", "full-duplex": "false"},
                                    {"name": "ether7", "status": "link-ok", "rate": "1Gbps", "full-duplex": "true"}]}
        inventory.store(db, tid, sw, inv, [])
        with operator_scope(db) as tx:
            found = [a for a in alerts.conditions(tx) if a.kind == "port_half_duplex"]
        assert [a.subject for a in found] == ["ether5"] and "100Mbps" in found[0].message
    finally:
        drop_db(name)


def test_stp_flapping_alert_from_inventory_counters():
    """Two inventories in a row: increment of the topology change counter → section stp_health → alert on the site gateway."""
    from mtcontroller import stp

    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        sw = _adopted(db, box, tid, sid, "S1", "10.200.1.9", "sw")
        inv = lambda n: {"bridges": [{"name": "bridge", "protocol-mode": "rstp"}],
                         "stp_bridges": [{"name": "bridge", "topology-changes": str(n), "last-topology-change": "49s"}]}
        inventory.store(db, tid, sw, inv(100), [], full=False)
        alerts.reconcile(db)
        assert ("stp_flapping", "STP") not in _kinds(db)
        inventory.store(db, tid, sw, inv(140), [], full=False)
        with operator_scope(db) as tx:
            h = inventory.load(tx, sw, ["stp_health"])["stp_health"]
            got = stp.alerts(tx)
        assert h["bridges"]["bridge"]["n"] == 140 and sum(h["bridges"]["bridge"]["b"].values()) == 40
        assert [(g["kind"], g["severity"], str(g["device_id"])) for g in got] == [("stp_flapping", "warning", str(sw))]
        alerts.reconcile(db)
        assert ("stp_flapping", "STP") in _kinds(db)
    finally:
        drop_db(name)


def test_vlan_conflict_alert_also_for_observed_device():
    from fixtures import modern

    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        sw = _adopted(db, box, tid, sid, "S2", "10.200.1.8", "sw")
        inv = modern()
        inv["bridge_ports"][1]["pvid"] = "20"
        inventory.store(db, tid, sw, inv, [], full=False)
        with operator_scope(db) as tx:
            found = [a for a in alerts.conditions(tx) if a.kind == "vlan_conflict"]
        assert [(a.subject, a.severity) for a in found] == [("ether2 (bridge) pvid_mismatch", "critical")]
        assert "pvid 20" in found[0].message
        inv["bridge_ports"][1]["pvid"] = "10"
        inventory.store(db, tid, sw, inv, [], full=False)
        with operator_scope(db) as tx:
            assert not [a for a in alerts.conditions(tx) if a.kind == "vlan_conflict"]
    finally:
        drop_db(name)


def _mail_target(tmp: Path, url="smtp://alerts%40firma.cz@mail.firma.cz:587") -> NotifyTarget:
    sec = tmp / "smtp.secret"
    sec.write_text("smtp-heslo\n")
    return NotifyTarget(name="mail", kind="email", url=url, secret_file=sec, min_severity="critical",
                        mail_from="mtc@firma.cz", mail_to=["noc@firma.cz", "admin@firma.cz"])


def test_email_config_validation():
    import pytest

    tmp = Path(tempfile.mkdtemp())
    _mail_target(tmp)
    with pytest.raises(Exception):
        NotifyTarget(name="m", kind="email", url="https://x.test", secret_file=tmp / "s",
                     mail_from="a@b.cz", mail_to=["c@d.cz"])
    with pytest.raises(Exception):
        NotifyTarget(name="m", kind="json", url="smtp://mail.test", secret_file=tmp / "s")
    with pytest.raises(Exception):
        NotifyTarget(name="m", kind="email", url="smtps://mail.test", secret_file=tmp / "s",
                     mail_from="a@b.cz", mail_to=["c@d.cz\nBcc: x@y.cz"])  # header injection
    with pytest.raises(Exception):
        NotifyTarget(name="m", kind="email", url="smtps://mail.test", secret_file=tmp / "s", mail_to=["c@d.cz"])


def test_email_starttls_before_login(monkeypatch=None):
    import smtplib

    tmp = Path(tempfile.mkdtemp())
    t = _mail_target(tmp)
    log = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            log.append(("connect", host, port))

        def ehlo(self):
            log.append(("ehlo",))

        def starttls(self, context=None):
            assert context is not None and context.verify_mode != 0  # verified certificate
            log.append(("starttls",))

        def login(self, user, pw):
            log.append(("login", user, pw))

        def send_message(self, msg):
            log.append(("send", msg["Subject"], msg["To"]))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            log.append(("quit",))

    orig = smtplib.SMTP
    smtplib.SMTP = FakeSMTP
    try:
        notify.send(t, {"id": 7, "tenant_id": "t", "severity": "critical", "kind": "offline",
                        "message": "gw: zařízení je offline\nřádek 2"}, False)
    finally:
        smtplib.SMTP = orig
    kinds = [x[0] for x in log]
    assert kinds == ["connect", "ehlo", "starttls", "ehlo", "login", "send", "quit"]
    assert log[0] == ("connect", "mail.firma.cz", 587)
    assert log[4] == ("login", "alerts@firma.cz", "smtp-heslo")
    assert log[5][1] == "[MTC] KRITICKÉ: gw: zařízení je offline" and log[5][2] == "noc@firma.cz, admin@firma.cz"


def test_email_deliver_uses_smtp_hook():
    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        a = _adopted(db, box, tid, sid, "A1", "10.200.1.1", "gw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline' WHERE id = %(d)s", {"d": a})
        alerts.reconcile(db)
        st = Settings.model_validate({**settings.model_dump(),
                                      "notify": [_mail_target(Path(tempfile.mkdtemp())).model_dump()]})
        sent = []
        assert notify.deliver(db, st, smtp=lambda t, m: sent.append(m["Subject"])) == 1
        assert sent and sent[0].startswith("[MTC] KRITICKÉ")
    finally:
        drop_db(name)


def test_mute():
    """Muting: the alert stays in the list with muted_until, is not sent and does not count into "To resolve"; after unmuting it is sent."""
    from mtcontroller import dash

    db, name, settings, box, app, tid, sid = _env()
    __import__("helpers").no_wait(db)
    try:
        a = _adopted(db, box, tid, sid, "A1", "10.200.1.1", "gw")
        b = _adopted(db, box, tid, sid, "B1", "10.200.1.2", "sw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline' WHERE id IN (%(a)s, %(b)s)", {"a": a, "b": b})
        alerts.reconcile(db)
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        lst = c.get(base + "/alerts").json()
        off = {x["device_id"]: x for x in lst if x["kind"] == "offline"}
        assert len(off) == 2 and all(x["muted_until"] is None for x in lst)
        assert c.post(f"{base}/alerts/{off[a]['id']}/mute", json_body={"scope": "alert", "hours": 5}).status_code == 400
        assert c.post(f"{base}/alerts/{off[a]['id']}/mute", json_body={"scope": "x", "hours": 24}).status_code == 400
        assert c.post(f"{base}/alerts/{off[a]['id']}/mute", json_body={"scope": "device", "hours": 24}).status_code == 200
        lst = {x["device_id"]: x for x in c.get(base + "/alerts").json() if x["kind"] == "offline"}
        assert lst[a]["muted_until"] and lst[a]["mute_id"] and lst[b]["muted_until"] is None
        with tenant_scope(db, tid) as tx:
            d = dash.site_dash(tx, sid, 24)
        assert all(t["device_id"] != a for t in d["todo"]) and any(t["device_id"] == b for t in d["todo"])
        assert d["todo_total"] == len(c.get(base + "/alerts").json()) - 1
        # notifications: the muted one is not sent, the second one is
        st = Settings.model_validate({**settings.model_dump(), "notify": [_talk_target(Path(tempfile.mkdtemp())).model_dump()]})
        sent = []
        notify.deliver(db, st, post=lambda u, bd, h: sent.append(json.loads(bd)["message"]))
        assert len(sent) == 1
        # the mute also applies to an alert that closes and reopens
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'adopted' WHERE id = %(a)s", {"a": a})
        alerts.reconcile(db)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline' WHERE id = %(a)s", {"a": a})
        alerts.reconcile(db)
        again = [x for x in c.get(base + "/alerts").json() if x["kind"] == "offline" and x["device_id"] == a][0]
        assert again["id"] != off[a]["id"] and again["muted_until"]
        # unmuting → the ongoing alert is sent; audit of both
        assert c.request("DELETE", f"{base}/alert-mutes/{again['mute_id']}").status_code == 200
        assert c.request("DELETE", f"{base}/alert-mutes/{again['mute_id']}").status_code == 404
        n = len(sent)
        notify.deliver(db, st, post=lambda u, bd, h: sent.append(json.loads(bd)["message"]))
        assert len(sent) == n + 1
        with operator_scope(db) as tx:
            acts = {r["action"] for r in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'alert.%%'")}
        assert {"alert.mute", "alert.unmute"} <= acts
        # kind everywhere: mutes offline on both devices; a foreign tenant cannot reach the alert
        assert c.post(f"{base}/alerts/{again['id']}/mute", json_body={"scope": "kind", "hours": 1}).status_code == 200
        assert all(x["muted_until"] for x in c.get(base + "/alerts").json() if x["kind"] == "offline")
        other = services.create_tenant(db, settings, "Jiná firma")
        assert c.post(f"/api/admin/tenants/{other['id']}/alerts/{again['id']}/mute", json_body={"scope": "alert", "hours": 1}).status_code == 404
    finally:
        drop_db(name)
