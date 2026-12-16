"""Notification targets managed in the administration: validation, encrypted secret, sending, permissions."""

import json

import pytest

from mtcontroller import alerts, notify, notifytargets
from mtcontroller.db import operator_scope
from mtcontroller.services import ServiceError

TOKEN = "123456789:AAH_abcdefghijklmnopqrstuvwxyz012345"
HOOK = "https://hooks.slack.com/services/T000/B000/tajnytoken"


def test_clean_validates_like_config():
    name, kind, cfg, secret, on = notifytargets.clean({"kind": "telegram", "name": " Dohled ", "chat_id": "-100123", "secret": TOKEN,
                                                       "thread_id": 5, "min_severity": "critical", "mail_from": "x@y.cz", "language": ""})
    assert (name, kind, secret, on) == ("Dohled", "telegram", TOKEN, True)
    assert cfg == {"chat_id": "-100123", "thread_id": 5, "min_severity": "critical"}        # foreign and empty fields gone
    assert notifytargets.clean({"kind": "email", "name": "m", "url": "smtps://u@mail.cz", "mail_from": "a@b.cz", "mail_to": "c@d.cz; e@f.cz"})[2]["mail_to"] == ["c@d.cz", "e@f.cz"]
    for bad in ({"kind": "telegram", "name": "t", "chat_id": "-1"},                                       # without a token
                {"kind": "telegram", "name": "t", "chat_id": "abc", "secret": TOKEN},
                {"kind": "telegram", "name": "t", "chat_id": "-1", "secret": "neco"},
                {"kind": "slack", "name": "s", "secret": "http://hooks.slack.com/x"},
                {"kind": "slack", "name": "", "secret": HOOK}, {"kind": "irc", "name": "x"},
                {"kind": "json", "name": "w", "url": "http://x", "secret": "s"},
                {"kind": "slack", "name": "s", "secret": HOOK, "min_severity": "fatal"},
                {"kind": "slack", "name": "s", "secret": HOOK, "enabled": "ano"}, [1]):
        with pytest.raises(ServiceError):
            notifytargets.clean(bad)
    # editing: the secret need not be sent again, the kind cannot be changed
    old = {"kind": "slack", "name": "s", "enabled": True, "config": {"min_severity": "warning"}, "has_secret": True}
    assert notifytargets.clean({"name": "s2", "min_severity": "info"}, old) == ("s2", "slack", {"min_severity": "info"}, None, True)
    with pytest.raises(ServiceError):
        notifytargets.clean({"kind": "telegram"}, old)


def test_api_lifecycle_secret_encrypted_and_delivery():
    from helpers import drop_db, no_wait
    from test_flow import _login
    from test_modules import _adopted, _env

    db, name, settings, box, app, tid, sid = _env()
    try:
        no_wait(db)
        c = _login(app)
        U = "/api/admin/system/notify-targets"
        first = c.get(U).json()
        assert first["targets"] == [] and "telegram" in first["kinds"] and first["tenants"][0]["id"] == str(tid)
        r = c.post(U, json_body={"kind": "telegram", "name": "Dohled", "chat_id": "-100123", "secret": TOKEN, "min_severity": "info"})
        assert r.status_code == 200, r.text
        tg = r.json()["id"]
        assert c.post(U, json_body={"kind": "slack", "name": "Dohled", "secret": HOOK}).status_code == 400       # same name
        sl = c.post(U, json_body={"kind": "slack", "name": "Slack", "secret": HOOK, "tenants": ["00000000-0000-0000-0000-000000000001"]}).json()["id"]
        lst = {t["name"]: t for t in c.get(U).json()["targets"]}
        assert lst["Dohled"]["has_secret"] and lst["Dohled"]["source"] == "db" and lst["Dohled"]["config"]["chat_id"] == "-100123"
        assert TOKEN not in c.get(U).text and "tajnytoken" not in c.get(U).text
        with operator_scope(db) as tx:
            raw = tx.fetchone("SELECT wrapped_key, ciphertext FROM notify_target WHERE id = %(i)s", {"i": tg})
            acts = [a["action"] for a in tx.fetchall("SELECT action FROM audit_log")]
            assert TOKEN.encode() not in bytes(raw["ciphertext"]) and "notify_target.create" in acts
            aud = json.dumps([a["after"] for a in tx.fetchall("SELECT after FROM audit_log WHERE action LIKE 'notify_target%%'")], default=str)
            assert TOKEN not in aud and "tajnytoken" not in aud
            # a blob moved to another record cannot be decrypted (the context is bound to the id)
            tx.execute("UPDATE notify_target SET wrapped_key = %(w)s, ciphertext = %(c)s WHERE id = %(i)s",
                       {"w": raw["wrapped_key"], "c": raw["ciphertext"], "i": sl})
        assert [t.name for t in notifytargets.stored(db, box)] == ["Dohled"]            # a broken target is skipped, the others run
        assert c.patch(f"{U}/{sl}", json_body={"secret": HOOK, "tenants": []}).status_code == 200
        # delivery: the alert goes to both targets from the database, the state of the last send is written
        _adopted(db, box, tid, sid, "S1", "10.200.1.9", "sw")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline'")
        alerts.reconcile(db)
        sent = []
        assert notify.deliver(db, settings, post=lambda url, body, headers: sent.append(url), box=box) == 1
        assert sorted(sent) == sorted([f"https://api.telegram.org/bot{TOKEN}/sendMessage", HOOK])
        assert notify.deliver(db, settings, post=lambda *a: sent.append("znovu"), box=box) == 0
        assert c.get(U).json()["targets"][0]["status"]["last_ok_at"]
        # without the key (box) the targets from the database are not used and nothing crashes
        assert notifytargets.stored(db, None) == []
        # editing without the secret keeps it; a disabled target is not used
        assert c.patch(f"{U}/{tg}", json_body={"name": "Dohled 2", "enabled": False}).status_code == 200
        assert [t.name for t in notifytargets.stored(db, box)] == ["Slack"]
        assert c.patch(f"{U}/{tg}", json_body={"chat_id": "abc"}).status_code == 400
        # test message: a service error comes back understandable and without the secret, success writes the state
        notifytargets.test(db, box, settings, tg, post=lambda url, body, headers: sent.append(("test", json.loads(body)["text"])))
        assert sent[-1][0] == "test" and "zkušební notifikace" in sent[-1][1]

        def boom(url, body, headers):
            raise OSError(f"spojení na {url} selhalo")
        with pytest.raises(ServiceError) as e:
            notifytargets.test(db, box, settings, tg, post=boom)
        assert TOKEN not in str(e.value) and "OSError" in str(e.value)
        st = {t["name"]: t for t in c.get(U).json()["targets"]}["Dohled 2"]["status"]
        assert st["last_error"] and TOKEN not in json.dumps(st)
        assert c.delete(f"{U}/{sl}").status_code == 200 and c.delete(f"{U}/{sl}").status_code == 404
        assert c.post(f"{U}/{tg}/neco").status_code == 404
        with operator_scope(db) as tx:
            acts = {a["action"] for a in tx.fetchall("SELECT action FROM audit_log")}
        assert {"notify_target.create", "notify_target.update", "notify_target.delete", "notify_target.test"} <= acts
    finally:
        drop_db(name)


def test_only_superadmin_and_file_targets_read_only(tmp_path):
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _env
    from mtcontroller.config import NotifyTarget

    db, name, settings, box, app, tid, sid = _env()
    try:
        (tmp_path / "s").write_text("tajne")
        object.__setattr__(settings, "notify", [NotifyTarget(name="soubor", kind="json", url="https://hook.test/x", secret_file=tmp_path / "s")])
        c = _login(app)
        U = "/api/admin/system/notify-targets"
        lst = c.get(U).json()["targets"]
        assert lst == [{"id": None, "source": "file", "name": "soubor", "kind": "json", "enabled": True,
                        "config": {"url": "https://hook.test/x", "min_severity": "warning"}, "has_secret": True, "status": {}}]
        # the name of a target from the file cannot be reused
        assert c.post(U, json_body={"kind": "slack", "name": "soubor", "secret": HOOK}).status_code == 400
        with operator_scope(db) as tx:
            tx.execute("UPDATE role_binding SET role = 'tenant_admin', tenant_id = %(t)s", {"t": str(tid)})
        c2 = c            # roles are read on every request
        assert c2.get(U).status_code in (403, 404) and c2.post(U, json_body={"kind": "slack", "name": "x", "secret": HOOK}).status_code in (403, 404)
    finally:
        drop_db(name)
