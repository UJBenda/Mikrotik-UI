"""Device backups: device selection, customer rules (interval / by the controller), version retention, API."""
import datetime as dt


def _exp(name):
    return f"# 2026-11-24 by RouterOS 7.24\n/system identity set name={name}\n/user add name=x password=tajne-{name}\n"


class ExportApi:
    """Device REST returning the export via the contents property."""

    def __init__(self, text, fail=False):
        self.text, self.fail, self.timeout = text, fail, 10
        self.made = False

    def get(self, path, **params):
        if self.fail:
            from mtcontroller.rosapi import RosApiError
            raise RosApiError(None, "timeout")
        return [{".id": "*1", "name": "mtc-backup.rsc", "size": str(len(self.text.encode())), "contents": self.text}] if self.made else []

    def post(self, path, body):
        from mtcontroller.rosapi import RosApiError
        if path == "/export":
            self.made = True
            return []
        raise RosApiError(400, "no such command")

    def delete(self, path):
        self.made = False

    def close(self):
        pass


def test_policy_and_cutoff():
    from mtcontroller import devbackup as d
    from mtcontroller.services import ServiceError

    p = d.validate({"mode": "custom", "every_hours": "12", "keep": 14, "monthly": 12, "only_changes": 1})
    assert p == {"mode": "custom", "every_hours": 12, "only_changes": True, "keep": 14, "weekly": 0, "monthly": 12}
    for bad in ({"mode": "x"}, {"every_hours": 0}, {"every_hours": 721}, {"keep": 0}, {"monthly": 200}):
        try:
            d.validate(bad)
            raise AssertionError(bad)
        except ServiceError:
            pass
    plan = {"enabled": True, "time": "02:30", "days": [1, 3, 5], "keep": 14, "weekly": 0, "monthly": 12}
    wed = dt.datetime(2026, 11, 25, 9, 0)                                   # Wednesday morning
    assert d.last_slot(plan, wed) == dt.datetime(2026, 11, 25, 2, 30)
    assert d.last_slot(plan, wed.replace(hour=1)) == dt.datetime(2026, 11, 23, 2, 30)   # not time yet → Monday
    assert d.last_slot({**plan, "enabled": False}, wed) is None
    assert d.cutoff({**p, "mode": "follow"}, plan, wed) == dt.datetime(2026, 11, 25, 2, 30)
    assert d.cutoff({**p, "mode": "follow"}, {**plan, "enabled": False}, wed) == wed - dt.timedelta(hours=24)
    assert d.cutoff(p, plan, wed) == wed - dt.timedelta(hours=12)
    eff = d.effective({**p, "mode": "follow", "keep": 99, "monthly": 0}, plan)
    assert (eff["keep"], eff["monthly"]) == (14, 12) and d.effective(p, plan) == p


def test_worker_selection_retention_and_api(monkeypatch):
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller import backup, devbackup, services
    from mtcontroller.db import operator_scope, tenant_scope
    from mtcontroller.worker import __main__ as worker

    db, name, settings, box, app, tid, sid = _env()
    try:
        a = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-hala")
        b = _adopted(db, box, tid, sid, "AP1", "10.200.1.3", "ap-sklad")
        state = {"a": "v1", "fail_b": False}
        monkeypatch.setattr(services, "device_api",
                            lambda tx, box_, dev, timeout=10.0: ExportApi(_exp(state["a"])) if str(dev["id"]) == a
                            else ExportApi(_exp("ap"), fail=state["fail_b"]))
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/device-backups"
        r = c.get(url + f"?site={sid}").json()
        assert r["policy"]["mode"] == "custom" and r["policy"]["keep"] == 365           # default = previous behaviour
        assert [x["name"] for x in r["devices"]] == ["ap-sklad", "sw-hala"] and all(x["enabled"] and x["versions"] == 0 for x in r["devices"])
        # exclude the AP from backups, rules: only changes, last 2 + 2 monthly
        r = c.post(url, json_body={"device_ids": [b], "enabled": False}).json()
        assert [x["enabled"] for x in r["devices"]] == [False, True]
        r = c.put(url, json_body={"mode": "custom", "every_hours": 6, "only_changes": True, "keep": 2, "monthly": 2}).json()
        assert r["policy"]["every_hours"] == 6 and r["effective"]["keep"] == 2
        assert c.put(url, json_body={"every_hours": 0}).status_code == 400
        assert worker.run_backups(db, box) == 1                                         # only the selected device
        assert worker.run_backups(db, box) == 0                                         # the interval has not elapsed yet
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM device_backup")["n"] == 1
            tx.execute("UPDATE device SET backup_at = now() - interval '7 hours'")
        assert worker.run_backups(db, box) == 1                                         # unchanged → no new version
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM device_backup")["n"] == 1
            assert tx.fetchone("SELECT backup_at > now() - interval '1 minute' AS ok FROM device WHERE id = %(d)s", {"d": a})["ok"]
            # older versions: 3 months back two at a time, so there is something to prune
            for i, days in enumerate((95, 80, 65, 50, 35, 20)):
                sealed = box.seal(_exp(f"old{i}").encode(), backup._ctx(a))
                tx.execute("""INSERT INTO device_backup (tenant_id, device_id, taken_at, size_bytes, sha256, content_sha, changed,
                                  wrapped_key, ciphertext, key_version)
                              VALUES (%(t)s, %(d)s, now() - make_interval(days => %(n)s), 10, %(s)s, %(s)s, true, %(w)s, %(c)s, %(k)s)""",
                           {"t": tid, "d": a, "n": days, "s": f"{i}" * 64, "w": sealed.wrapped_key, "c": sealed.ciphertext,
                            "k": sealed.key_version})
            tx.execute("UPDATE device SET backup_at = now() - interval '7 hours'")
        state["a"] = "v2"
        assert worker.run_backups(db, box) == 1                                         # change → new version + pruning
        with tenant_scope(db, tid) as tx:
            vs = devbackup.versions(tx, a)
            assert vs[0]["latest"] and vs[0]["changed"] and len(vs) <= 2 + 2 and len(vs) >= 3
        r = c.get(f"/api/admin/tenants/{tid}/devices/{a}/backups").json()["versions"]
        assert len(r) == len(vs) and r[0]["id"] == vs[0]["id"]
        # comparing an older version with the current one: what a revert would change (passwords are masked)
        old = r[1]["id"]
        dfr = c.get(f"/api/admin/tenants/{tid}/devices/{a}/backups/{old}/diff?against=latest").json()
        assert "--- aktuální" in dfr["diff"] and "+++ vybraná verze" in dfr["diff"] and "-/system identity set name=v2" in dfr["diff"]
        assert "tajne" not in dfr["diff"] and dfr["latest_id"] == r[0]["id"]
        assert c.get(f"/api/admin/tenants/{tid}/devices/{a}/backups/{r[0]['id']}/diff?against=latest").json()["diff"] == ""
        # backup error: written to the device and the next attempt only in an hour
        c.post(url, json_body={"device_ids": [b], "enabled": True})
        state["fail_b"] = True
        assert worker.run_backups(db, box) == 0
        ov = {x["name"]: x for x in c.get(url).json()["devices"]}
        assert "timeout" in ov["ap-sklad"]["error"] and ov["sw-hala"]["error"] is None and ov["sw-hala"]["changes"] >= 1
        state["fail_b"] = False
        assert worker.run_backups(db, box) == 0                                         # waits an hour
        assert c.post(f"/api/admin/tenants/{tid}/devices/{b}/backup", json_body={}).status_code == 200   # "Back up now"
        assert worker.run_backups(db, box) == 1
        assert {x["name"]: x for x in c.get(url).json()["devices"]}["ap-sklad"]["error"] is None
        # the "by the controller backup" mode takes over its retention
        r = c.put(url, json_body={"mode": "follow"}).json()
        assert r["policy"]["mode"] == "follow" and r["effective"]["keep"] == r["plan"]["keep"]
        with operator_scope(db) as tx:
            acts = {x["action"] for x in tx.fetchall("SELECT action FROM audit_log")}
        assert {"tenant.device_backup_policy", "device.backup_disabled", "device.backup_enabled"} <= acts
    finally:
        drop_db(name)


def test_only_changes_default_prunes_identical_versions(monkeypatch):
    """Default: an identical backup is not stored – the device only records "no change since"; older identical
    scheduled versions are pruned (the first version of each state and backups before a change stay)."""
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller import backup, services
    from mtcontroller.db import operator_scope
    from mtcontroller.worker import __main__ as worker

    db, name, settings, box, app, tid, sid = _env()
    try:
        a = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-hala")
        monkeypatch.setattr(services, "device_api", lambda tx, box_, dev, timeout=10.0: ExportApi(_exp("v1")))
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/device-backups"
        assert c.get(url).json()["policy"]["only_changes"] is True
        # history from before: the same configuration stored every day + one backup before a change (stays)
        with operator_scope(db) as tx:
            for i, (days, changed, reason) in enumerate(((9, True, "scheduled"), (8, False, "scheduled"), (7, False, "pre-change"),
                                                         (6, False, "scheduled"), (5, False, "scheduled"))):
                sealed = box.seal(_exp("v1").encode(), backup._ctx(a))
                tx.execute("""INSERT INTO device_backup (tenant_id, device_id, taken_at, reason, size_bytes, sha256, content_sha,
                                  changed, wrapped_key, ciphertext, key_version)
                              VALUES (%(t)s, %(d)s, now() - make_interval(days => %(n)s), %(r)s, 10, %(s)s, %(s)s, %(c)s,
                                      %(w)s, %(x)s, %(k)s)""",
                           {"t": tid, "d": a, "n": days, "r": reason, "c": changed,
                            "s": __import__("hashlib").sha256(backup.normalize(_exp("v1")).encode()).hexdigest(),
                            "w": sealed.wrapped_key, "x": sealed.ciphertext, "k": sealed.key_version})
            tx.execute("UPDATE device SET backup_at = now() - interval '2 days'")
        assert worker.run_backups(db, box) == 1
        with operator_scope(db) as tx:
            left = tx.fetchall("SELECT reason, changed FROM device_backup ORDER BY id")
        # the first version of the state, the pre-change one and the newest stay; nothing new was stored
        assert [(r["reason"], r["changed"]) for r in left] == [("scheduled", True), ("pre-change", False), ("scheduled", False)]
        d = c.get(url).json()["devices"][0]
        assert d["versions"] == 3 and d["checked_at"] > d["last_change"] and d["checked_at"] > d["backup_at"]
    finally:
        drop_db(name)
