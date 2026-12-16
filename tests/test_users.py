"""Tenant users: adding, roles, removal, password change, MFA reset."""

from helpers import drop_db
from test_flow import PASSWORD, _login
from test_modules import _env

from mtcontroller import auth, services
from mtcontroller.db import operator_scope


def _sessions(db, email):
    with operator_scope(db) as tx:
        return tx.fetchone("""SELECT count(*) AS n FROM app_session s JOIN app_user u ON u.id = s.user_id
                              WHERE u.email = %(e)s""", {"e": email})["n"]


def test_add_role_remove_and_isolation():
    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/users"
        r = c.post(base, json_body={"email": "Technik@Firma.cz", "role": "technician"})
        assert r.status_code == 201, r.text
        temp = r.json()["temp_password"]
        uid = r.json()["user_id"]
        assert temp and len(temp) >= 12 and r.json()["email"] == "technik@firma.cz"
        assert c.post(base, json_body={"email": "technik@firma.cz", "role": "readonly"}).status_code == 400
        assert c.post(base, json_body={"email": "x@y.cz", "role": "superadmin"}).status_code == 400
        # the temporary password nowhere in the audit
        with operator_scope(db) as tx:
            blob = str(tx.fetchall("SELECT after FROM audit_log WHERE action = 'user.add'"))
        assert temp not in blob and "new_account" in blob

        # a technician logs in with the temporary password, sets up MFA, but may not manage users
        t = _login(app, "technik@firma.cz", temp)
        assert t.get(base).status_code == 404
        assert t.get(f"/api/admin/tenants/{tid}/devices").status_code == 200

        # an existing account from another tenant only gets the role (no new password)
        other = services.create_tenant(db, settings, "Jina")
        r = c.post(f"/api/admin/tenants/{other['id']}/users", json_body={"email": "technik@firma.cz", "role": "readonly"})
        assert r.status_code == 201 and r.json()["temp_password"] is None

        users = {u["email"]: u for u in c.get(base).json()}
        assert users["technik@firma.cz"]["role"] == "technician" and users["technik@firma.cz"]["mfa"] is True
        assert c.patch(f"{base}/{uid}", json_body={"role": "tenant_admin"}).status_code == 200
        assert t.get(base).status_code == 200  # the new role applies at once
        # nothing to oneself
        me = t.get("/api/admin/me").json()
        assert me["tenants"][str(tid)] == "tenant_admin"
        assert t.patch(f"{base}/{uid}", json_body={"role": "readonly"}).status_code == 400
        assert t.request("DELETE", f"{base}/{uid}").status_code == 400
        # removal from the tenant (stays in another tenant → sessions are not deleted)
        assert c.request("DELETE", f"{base}/{uid}").status_code == 200
        assert t.get(base).status_code == 404
        assert _sessions(db, "technik@firma.cz") >= 1
        assert c.request("DELETE", f"/api/admin/tenants/{other['id']}/users/{uid}").status_code == 200
        assert _sessions(db, "technik@firma.cz") == 0  # no role, no sessions
    finally:
        drop_db(name)


def test_change_password_and_mfa_reset():
    db, name, settings, box, app, tid, sid = _env()
    try:
        c = _login(app)
        r = c.post(f"/api/admin/tenants/{tid}/users", json_body={"email": "op@firma.cz", "role": "technician"})
        temp, uid = r.json()["temp_password"], r.json()["user_id"]
        o = _login(app, "op@firma.cz", temp)
        auth.login(db, "op@firma.cz", temp, 8)  # second session (another browser)
        assert _sessions(db, "op@firma.cz") == 2
        r = o.post("/api/admin/me/password", json_body={"old": "spatne-heslo-123", "new": "NoveHeslo-12345"})
        assert r.status_code == 400
        with operator_scope(db) as tx:  # the failure is written despite the error
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'auth.password_change_failed'")["n"] == 1
        assert o.post("/api/admin/me/password", json_body={"old": temp, "new": "kratke"}).status_code == 400
        assert o.post("/api/admin/me/password", json_body={"old": temp, "new": "NoveHeslo-12345"}).status_code == 200
        assert _sessions(db, "op@firma.cz") == 1  # other sessions ended, this one stayed
        assert o.get("/api/admin/me").status_code == 200
        auth.login(db, "op@firma.cz", "NoveHeslo-12345", 8)  # the new password works

        # only a superadmin may reset MFA
        assert o.post(f"/api/admin/users/{uid}/reset-mfa").status_code == 404
        assert c.post(f"/api/admin/users/{uid}/reset-mfa").status_code == 200
        assert _sessions(db, "op@firma.cz") == 0
        _, info = auth.login(db, "op@firma.cz", "NoveHeslo-12345", 8)
        assert info["mfa"] == "setup"
        # superadmin's own password (PASSWORD) – a wrong old one does not pass
        assert c.post("/api/admin/me/password", json_body={"old": PASSWORD + "x", "new": "JineHeslo-123456"}).status_code == 400
    finally:
        drop_db(name)
