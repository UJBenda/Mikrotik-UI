"""Personal RouterOS accounts of controller users (rosaccounts.py)."""
import re

from helpers import drop_db, make_managed
from test_flow import PASSWORD, _device_post, _login
from test_modules import _adopted, _env

from mtcontroller import auth, rosaccounts, services
from mtcontroller.db import operator_scope


def _ack(app, s, key):
    cid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
    assert _device_post(app, f"/api/checkin/ack?id={cid}&status=done", key).text == "ok\n"


def _state(db, dev):
    with operator_scope(db) as tx:
        r = tx.fetchone("SELECT state FROM ros_account_device WHERE device_id = %(d)s", {"d": dev})
        return (r or {}).get("state") or {}


def test_name_suggestion_and_script():
    db, name, settings, box, app, tid, sid = _env()
    try:
        with operator_scope(db) as tx:
            assert rosaccounts.suggest(tx, "karel.dvorak@firma.cz") == "kdvorak"
            assert rosaccounts.suggest(tx, "info@firma.cz") == "info"
            assert rosaccounts.suggest(tx, "admin@example.cz") == "admin2"      # "admin" is reserved
            assert rosaccounts.suggest(tx, "9x@firma.cz") == "xuser"
        pw = rosaccounts.generate()
        assert len(pw) == 20 and not set(pw) & set("0O1lI") and pw != rosaccounts.generate()
    finally:
        drop_db(name)


def test_account_goes_to_managed_devices_and_follows_the_role():
    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")            # managed
        _adopted(db, box, tid, sid, "SW2", "10.200.1.3", "sw-mon")              # monitored
        make_managed(db, sw)
        r = c.post(f"/api/admin/tenants/{tid}/users", json_body={"email": "karel.dvorak@firma.cz", "role": "technician"})
        assert r.status_code == 201, r.text
        uid = next(u["id"] for u in c.get(f"/api/admin/tenants/{tid}/users").json() if u["email"].startswith("karel"))
        v = c.get(f"/api/admin/users/{uid}/ros-account").json()
        assert v["exists"] is False and v["name"] == "kdvorak" and v["tenants"][0]["group"] == "write", v
        # reserved and malformed names
        for bad in ("admin", "mtc-ctl", "Ab", "x y", "mtcfoo"):
            assert c.put(f"/api/admin/users/{uid}/ros-account", json_body={"name": bad}).status_code == 400, bad
        v = c.put(f"/api/admin/users/{uid}/ros-account", json_body={"name": "kdvorak", "enabled": True, "scope": "all"}).json()
        assert v["exists"] and v["tenants"][0]["pending_n"] == 1 and v["tenants"][0]["skipped"] == 1, v
        # the managed switch gets the command; the monitored one nothing
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert '/user add name="kdvorak" group=write password=' in s and 'comment="mtc user"' in s, s
        assert '/user set [find name="kdvorak" comment="mtc user"] group=write' in s
        assert "nic k provedeni" in _device_post(app, "/api/checkin", "key-SW2", {"sstp": "up"}).text
        with operator_scope(db) as tx:
            # the password is nowhere in the database in plain text: not in the command, not in the audit
            pw = rosaccounts._password(tx, box, tid, uid)
            dump = str(tx.fetchall("SELECT params, result FROM device_command")) + str(tx.fetchall("SELECT before, after FROM audit_log"))
        assert pw and pw in s.replace("", "") and pw not in dump
        _ack(app, s, "key-SW1")
        assert _state(db, sw) == {"kdvorak": {"u": uid, "g": "write", "r": 1}}
        v = c.get(f"/api/admin/users/{uid}/ros-account").json()
        assert v["tenants"][0]["ok"] == 1 and v["tenants"][0]["pending_n"] == 0
        assert rosaccounts.sync(db, box) == 0                                   # nothing to do
        row = next(u for u in c.get(f"/api/admin/tenants/{tid}/users").json() if u["id"] == uid)
        assert row["ros_account"] == {"user_id": uid, "name": "kdvorak", "group": "write", "ok": 1, "pending_n": 0, "skipped": 1}
        # the role changes → the group changes
        assert c.patch(f"/api/admin/tenants/{tid}/users/{uid}", json_body={"role": "readonly"}).status_code == 200
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert "group=read password=" in s
        _ack(app, s, "key-SW1")
        # a new password from the administrator: nobody is shown it, the device gets it
        r = c.post(f"/api/admin/users/{uid}/ros-account/reset", json_body={"tenant_id": tid})
        assert r.status_code == 200 and "password" not in r.text
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        with operator_scope(db) as tx:
            pw2 = rosaccounts._password(tx, box, tid, uid)
        assert pw2 != pw and pw2 in s.replace("", "")
        _ack(app, s, "key-SW1")
        assert _state(db, sw)["kdvorak"]["r"] == 2
        # the user loses the tenant → the account is removed from the device
        assert c.delete(f"/api/admin/tenants/{tid}/users/{uid}").status_code == 200
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert '/user remove [find name="kdvorak" comment="mtc user"]' in s and "user add" not in s
        _ack(app, s, "key-SW1")
        assert _state(db, sw) == {}
        with operator_scope(db) as tx:
            acts = {r["action"] for r in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'ros_account.%%'")}
        assert {"ros_account.save", "ros_account.push", "ros_account.reset"} <= acts
    finally:
        drop_db(name)


def test_monitored_devices_only_where_allowed():
    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        _adopted(db, box, tid, sid, "SW2", "10.200.1.3", "sw-mon")              # monitored
        me = c.get("/api/admin/me").json()["id"]
        assert c.put(f"/api/admin/users/{me}/ros-account", json_body={"name": "martin"}).status_code == 200
        assert "nic k provedeni" in _device_post(app, "/api/checkin", "key-SW2", {"sstp": "up"}).text
        mine = c.get("/api/admin/me/ros-accounts").json()
        assert mine["name"] == "martin" and mine["tenants"][0]["skipped"] == 1 and mine["tenants"][0]["group"] == "full"
        assert mine["tenants"][0]["command"] == '/user add name=martin group=full password="TVOJE-HESLO" comment="mtc user"'
        st = c.get("/api/admin/ros-accounts/settings").json()
        assert st["monitored"] is False and st["sites"][0]["mode"] is None and st["sites"][0]["monitored"] == 1
        # allowed for the site → the account is made
        assert c.put("/api/admin/ros-accounts/settings", json_body={"sites": {sid: True}}).status_code == 200
        s = _device_post(app, "/api/checkin", "key-SW2", {"sstp": "up"}).text
        assert '/user add name="martin" group=full' in s
        _ack(app, s, "key-SW2")
        # globally on, but the site says no → the account the controller made goes away again
        r = c.put("/api/admin/ros-accounts/settings", json_body={"monitored": True, "sites": {sid: False}})
        assert r.json()["monitored"] is True and r.json()["sites"][0]["mode"] is False
        s = _device_post(app, "/api/checkin", "key-SW2", {"sstp": "up"}).text
        assert '/user remove [find name="martin" comment="mtc user"]' in s
        _ack(app, s, "key-SW2")
        # back to "as the global setting" (on)
        assert c.put("/api/admin/ros-accounts/settings", json_body={"sites": {sid: None}}).status_code == 200
        assert "user add" in _device_post(app, "/api/checkin", "key-SW2", {"sstp": "up"}).text
        assert c.put("/api/admin/ros-accounts/settings", json_body={"sites": {sid: "yes"}}).status_code == 400
    finally:
        drop_db(name)


def test_only_the_owner_sees_the_password():
    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        make_managed(db, sw)
        me = c.get("/api/admin/me").json()["id"]
        assert c.put(f"/api/admin/users/{me}/ros-account", json_body={"name": "martin"}).status_code == 200
        # a wrong controller password: refused and audited
        r = c.post("/api/admin/me/ros-accounts/reveal", json_body={"tenant_id": tid, "password": "wrong-password-1"})
        assert r.status_code == 400 and "password" not in r.json()
        r = c.post("/api/admin/me/ros-accounts/reveal", json_body={"tenant_id": tid, "password": PASSWORD})
        assert r.status_code == 200, r.text
        pw = r.json()["password"]
        with operator_scope(db) as tx:
            assert pw == rosaccounts._password(tx, box, tid, me)
            acts = [r["action"] for r in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'ros_account.reveal%%' ORDER BY id")]
        assert acts == ["ros_account.reveal_failed", "ros_account.reveal"]
        assert c.get("/api/admin/me/ros-accounts").json()["tenants"][0]["shown_at"]
        # an own password: not the controller password, not a short one, ASCII only
        for new in (PASSWORD, "short", "příliš-žluťoučké-heslo"):
            r = c.post("/api/admin/me/ros-accounts/password", json_body={"tenant_id": tid, "password": PASSWORD, "new": new})
            assert r.status_code == 400, new
        r = c.post("/api/admin/me/ros-accounts/password", json_body={"tenant_id": tid, "password": PASSWORD, "new": "Moje-Vlastni-Heslo-77"})
        assert r.status_code == 200 and r.json()["tenants"] == 1
        s = _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up"}).text
        assert 'password="Moje-Vlastni-Heslo-77"' in s
        m = c.get("/api/admin/me/ros-accounts").json()["tenants"][0]
        assert m["custom"] is True and m["shown_at"] is None
        # another user: an administrator of the tenant sees neither the account of others nor any password
        with operator_scope(db) as tx:
            other = auth.create_user(tx, "tech@firma.cz", PASSWORD)
            tx.execute("INSERT INTO role_binding (user_id, role, tenant_id) VALUES (%(u)s, 'tenant_admin', %(t)s)", {"u": other, "t": tid})
        from mtcontroller.web import admin as _admin
        _admin._attempts.clear()
        c2 = _login(app, "tech@firma.cz")
        assert c2.get(f"/api/admin/users/{me}/ros-account").status_code == 404
        assert c2.put(f"/api/admin/users/{me}/ros-account", json_body={"name": "hacked"}).status_code == 404
        assert c2.get("/api/admin/ros-accounts/settings").status_code == 404
        assert c2.get("/api/admin/me/ros-accounts").json()["exists"] is False
        # … but may have a new password generated for the tenant (without seeing it); not for all tenants
        assert c2.post(f"/api/admin/users/{me}/ros-account/reset", json_body={"tenant_id": tid}).status_code == 200
        assert c2.post(f"/api/admin/users/{me}/ros-account/reset", json_body={}).status_code == 400
        assert services is not None
    finally:
        drop_db(name)
