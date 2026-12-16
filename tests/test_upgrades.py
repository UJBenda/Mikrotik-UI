"""Staged site update: order, waiting for the return, stopping on error."""

import datetime as dt

import pytest
from helpers import drop_db
from test_flow import _login
from test_modules import _adopted, _env

from mtcontroller import inventory, services, upgrades
from mtcontroller.db import operator_scope, tenant_scope


def _dev(db, box, tid, sid, serial, ip, ident, role, latest="7.20.5", backup=False):
    did = _adopted(db, box, tid, sid, serial, ip, ident)
    with tenant_scope(db, tid) as tx:
        # backups off = the backup step before the update is skipped (tested separately in test_backup_before_upgrade)
        tx.execute("UPDATE device SET role = %(r)s, backup_enabled = %(b)s WHERE id = %(d)s", {"r": role, "d": did, "b": backup})
    inventory.store(db, tid, did, {"update": {"channel": "stable", "latest-version": latest}}, [])
    return did


def _cmd(db, did):
    with operator_scope(db) as tx:
        return tx.fetchone("""SELECT id, status::text AS status, params FROM device_command
                              WHERE device_id = %(d)s AND kind = 'upgrade' ORDER BY id DESC LIMIT 1""", {"d": did})


def _finish_cmd(db, did, status="done", version="7.20.5 (stable)"):
    with operator_scope(db) as tx:
        tx.execute("""UPDATE device_command SET status = %(s)s, finished_at = now()
                      WHERE device_id = %(d)s AND kind = 'upgrade' AND status IN ('queued', 'sent')""",
                   {"s": status, "d": did})
        if status == "done":
            tx.execute("UPDATE device SET ros_version = %(v)s, last_checkin_at = now() WHERE id = %(d)s",
                       {"v": version, "d": did})


def _fw_inv(db, tid, did, cur, up):
    """Full inventory after the restart (timed after the firmware command confirmation + FW_SETTLE)."""
    inventory.store(db, tid, did, {"routerboard": {"current-firmware": cur, "upgrade-firmware": up}}, [])
    with operator_scope(db) as tx:
        tx.execute("UPDATE device SET inventory_full_at = now() + interval '3 minutes' WHERE id = %(d)s", {"d": did})


def _job(db, jid):
    with operator_scope(db) as tx:
        return tx.fetchone("SELECT status::text AS status, steps, message FROM upgrade_job WHERE id = %(j)s", {"j": jid})


def test_rolling_upgrade_order_wait_and_stop():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _dev(db, box, tid, sid, "GW1", "10.200.1.1", "gw", "gateway")
        sw = _dev(db, box, tid, sid, "SW1", "10.200.1.2", "sw", "switch")
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.3", "ap", "ap")
        _dev(db, box, tid, sid, "AP2", "10.200.1.4", "ap-bad", "ap", latest="7.24.2")  # critical issue
        res = upgrades.start(db, tid, sid)
        jid = res["job_id"]
        assert [s["label"] for s in res["steps"]] == ["ap", "sw", "gw"]  # edge first, gateway last
        with pytest.raises(services.ServiceError):
            upgrades.start(db, tid, sid)  # only one running per site

        assert upgrades.advance(db) == 1
        assert _cmd(db, ap)["params"]["version"] == "7.20.5" and _cmd(db, sw) is None
        assert upgrades.advance(db) == 0  # waits for the AP to return
        _finish_cmd(db, ap)
        assert upgrades.advance(db) == 1
        steps = _job(db, jid)["steps"]
        assert [s["status"] for s in steps] == ["done", "running", "pending"]
        # the switch refuses the update → stop, leave the gateway alone
        _finish_cmd(db, sw, status="failed")
        upgrades.advance(db)
        j = _job(db, jid)
        assert j["status"] == "stopped" and "sw" in j["message"]
        assert [s["status"] for s in j["steps"]] == ["done", "failed", "pending"] and _cmd(db, gw) is None

        # new job: sw and gw remain; sw does not return → timeout
        jid2 = upgrades.start(db, tid, sid)["job_id"]
        upgrades.advance(db)
        assert upgrades.advance(db, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=10)) == 0
        upgrades.advance(db, now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=31))
        j = _job(db, jid2)
        assert j["status"] == "stopped" and "nevrátilo" in j["message"] and _cmd(db, gw) is None
    finally:
        drop_db(name)


def test_canary_soak():
    """The first device is watched after the update; when it is not fine, the rest stays unchanged."""
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _dev(db, box, tid, sid, "GW1", "10.200.1.1", "gw", "gateway")
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.3", "ap", "ap")
        now = dt.datetime.now(dt.timezone.utc)
        jid = upgrades.start(db, tid, sid, canary=10)["job_id"]
        assert _job(db, jid)["steps"][0]["canary"] == 10 and "canary" not in _job(db, jid)["steps"][1]
        upgrades.advance(db, now=now)
        _finish_cmd(db, ap)
        assert upgrades.advance(db, now=now) == 1
        st = _job(db, jid)["steps"]
        assert [s["status"] for s in st] == ["soak", "pending"] and "10 min" in st[0]["message"]
        assert upgrades.advance(db, now=now + dt.timedelta(minutes=4)) == 0 and _cmd(db, gw) is None  # still being watched
        # after the time elapses fine → continues with the gateway
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET last_checkin_at = %(t)s WHERE id = %(d)s", {"t": now + dt.timedelta(minutes=10), "d": ap})
        assert upgrades.advance(db, now=now + dt.timedelta(minutes=11)) == 1
        assert [s["status"] for s in _job(db, jid)["steps"]] == ["done", "running"] and _cmd(db, gw)
        upgrades.cancel(db, tid, jid)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET status = 'failed', finished_at = now() WHERE device_id = %(d)s", {"d": gw})
            tx.execute("UPDATE device SET ros_version = '7.19 (stable)' WHERE id = %(d)s", {"d": ap})

        # the canary drops out during watching → stop, the gateway unchanged
        jid = upgrades.start(db, tid, sid, canary=10)["job_id"]
        upgrades.advance(db, now=now)
        _finish_cmd(db, ap)
        upgrades.advance(db, now=now)
        with operator_scope(db) as tx:
            n = tx.fetchone("SELECT count(*) AS n FROM device_command WHERE device_id = %(d)s AND kind = 'upgrade'", {"d": gw})["n"]
            tx.execute("UPDATE device SET state = 'offline' WHERE id = %(d)s", {"d": ap})
        assert upgrades.advance(db, now=now + dt.timedelta(minutes=2)) == 1
        j = _job(db, jid)
        assert j["status"] == "stopped" and "první zařízení" in j["message"] and "vypadlo" in j["message"]
        assert [s["status"] for s in j["steps"]] == ["failed", "pending"]
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM device_command WHERE device_id = %(d)s AND kind = 'upgrade'", {"d": gw})["n"] == n
            tx.execute("UPDATE device SET state = 'adopted', ros_version = '7.19 (stable)' WHERE id = %(d)s", {"d": ap})

        # a critical alert opened after the update → stop
        jid = upgrades.start(db, tid, sid, canary=10)["job_id"]
        upgrades.advance(db, now=now)
        _finish_cmd(db, ap)
        upgrades.advance(db, now=now)
        with operator_scope(db) as tx:
            tx.execute("""INSERT INTO alert (tenant_id, device_id, kind, subject, severity, message, opened_at)
                          VALUES (%(t)s, %(d)s, 'test', 'x', 'critical', 'ap: rádia neběží', %(o)s)""",
                       {"t": tid, "d": ap, "o": now + dt.timedelta(minutes=1)})
        upgrades.advance(db, now=now + dt.timedelta(minutes=2))
        j = _job(db, jid)
        assert j["status"] == "stopped" and "rádia neběží" in j["message"]
        # a single device needs no canary; a nonsensical value is refused
        with pytest.raises(services.ServiceError):
            upgrades.start(db, tid, sid, canary="x")
    finally:
        drop_db(name)


def test_api_skip_cancel_and_isolation():
    db, name, settings, box, app, tid, sid = _env()
    try:
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.3", "ap", "ap")
        gw = _dev(db, box, tid, sid, "GW1", "10.200.1.1", "gw", "gateway")
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/sites/{sid}/upgrade"
        prev = c.get(base).json()
        assert [x["label"] for x in prev["candidates"]] == ["ap", "gw"] and prev["jobs"] == []
        r = c.post(base)
        assert r.status_code == 201, r.text
        jid = r.json()["job_id"]
        # a device updated manually in the meantime → the step is skipped
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET ros_version = '7.20.5 (stable)' WHERE id = %(d)s", {"d": ap})
        upgrades.advance(db)
        assert _job(db, jid)["steps"][0]["status"] == "skipped"
        upgrades.advance(db)
        assert _cmd(db, gw) is not None
        assert c.post(f"/api/admin/tenants/{tid}/upgrade-jobs/{jid}/cancel").status_code == 200
        assert _job(db, jid)["status"] == "cancelled"
        _finish_cmd(db, gw)
        assert upgrades.advance(db) == 0  # a cancelled job no longer moves
        # another tenant neither sees nor cancels the job
        other = services.create_tenant(db, settings, "Jina")
        with tenant_scope(db, other["id"]) as tx:
            assert tx.fetchall("SELECT id FROM upgrade_job") == []
        with operator_scope(db) as tx:
            acts = [r["action"] for r in tx.fetchall("SELECT action FROM audit_log ORDER BY id")]
        assert "site.upgrade_start" in acts and "site.upgrade_cancel" in acts
    finally:
        drop_db(name)


def test_topology_order_and_manual():
    """From the edge of the network by neighbours (gateway → sw-core → sw-sklad → ap); manually own selection and order."""
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _dev(db, box, tid, sid, "GW1", "10.200.1.1", "gw", "gateway")
        core = _dev(db, box, tid, sid, "SW1", "10.200.1.2", "sw-core", "switch")
        sklad = _dev(db, box, tid, sid, "SW2", "10.200.1.3", "sw-sklad", "switch")
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.4", "ap", "ap")

        def link(a, b, port):
            with operator_scope(db) as tx:
                cur = tx.fetchone("SELECT data FROM device_inventory WHERE device_id = %(d)s AND section = 'neighbors'",
                                  {"d": a})
            rows = (cur["data"] if cur else []) + [{"interface": port, "identity": b}]
            inventory.store(db, tid, a, {"neighbors": rows}, [])

        link(gw, "sw-core", "ether2")
        link(core, "sw-sklad", "ether5")
        link(sklad, "ap", "ether3")
        with tenant_scope(db, tid) as tx:
            c = upgrades.candidates(tx, sid)
        assert [(x["identity"], x["depth"]) for x in c] == [("ap", 3), ("sw-sklad", 2), ("sw-core", 1), ("gw", 0)]
        # manually: only two devices in my order
        res = upgrades.start(db, tid, sid, order=[core, ap])
        assert [s["label"] for s in res["steps"]] == ["sw-core", "ap"]
        with operator_scope(db) as tx:
            tx.execute("UPDATE upgrade_job SET status = 'stopped'")
        with pytest.raises(services.ServiceError):
            upgrades.start(db, tid, sid, order=[core, core])
        with pytest.raises(services.ServiceError):
            upgrades.start(db, tid, sid, order=["00000000-0000-0000-0000-000000000000"])
        # API: order in the POST body
        c2 = _login(app)
        r = c2.post(f"/api/admin/tenants/{tid}/sites/{sid}/upgrade", json_body={"order": [ap]})
        assert r.status_code == 201 and [s["label"] for s in r.json()["steps"]] == ["ap"]
        g = c2.get(f"/api/admin/tenants/{tid}/sites/{sid}/upgrade").json()
        assert [x["depth"] for x in g["candidates"]] == [3, 2, 1, 0]
    finally:
        drop_db(name)


def _fw_cmd(db, did):
    with operator_scope(db) as tx:
        return tx.fetchone("""SELECT id, status::text AS status, params FROM device_command
                              WHERE device_id = %(d)s AND kind = 'firmware' ORDER BY id DESC LIMIT 1""", {"d": did})


def test_firmware_follows_routeros_upgrade():
    """RouterBOOT follows right after RouterOS: the firmware command after the new version is reported, the job waits for it."""
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _dev(db, box, tid, sid, "GW1", "10.200.1.1", "gw", "gateway")
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.3", "ap", "ap")
        now = dt.datetime.now(dt.timezone.utc)

        def report(did, version, state="adopted"):
            with tenant_scope(db, tid) as tx:
                dev = tx.fetchone("SELECT id, ros_version FROM device WHERE id = %(d)s", {"d": did})
                services._firmware_follow(tx, tid, dev, version, state)
                tx.execute("UPDATE device SET ros_version = %(v)s, last_checkin_at = now() WHERE id = %(d)s",
                           {"v": version, "d": did})

        # a version change without an update from the controller (someone did it manually) → nothing is forced
        report(gw, "7.19.1 (stable)")
        assert _fw_cmd(db, gw) is None
        jid = upgrades.start(db, tid, sid)["job_id"]
        upgrades.advance(db, now=now)
        with operator_scope(db) as tx:
            tx.execute("""UPDATE device_command SET status = 'done', finished_at = now()
                          WHERE device_id = %(d)s AND kind = 'upgrade'""", {"d": ap})
        report(ap, "7.20.5 (stable)")
        fw = _fw_cmd(db, ap)
        assert fw and fw["status"] == "queued" and fw["params"]["after_upgrade"] == _cmd(db, ap)["id"]
        report(ap, "7.20.5 (stable)")                      # the next check-in adds nothing
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM device_command WHERE kind = 'firmware'")["n"] == 1
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'device.firmware_follow'")["n"] == 1
        # the job waits until the firmware runs and the device reports again after it
        assert upgrades.advance(db, now=now) == 0
        st = _job(db, jid)["steps"]
        assert st[0]["status"] == "running" and "RouterBOOT" in st[0]["message"] and _cmd(db, gw) is None
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET status = 'done', finished_at = now() WHERE id = %(i)s", {"i": fw["id"]})
        assert upgrades.advance(db, now=now) == 0          # confirmed, but the restart has not happened yet
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET last_checkin_at = now() + interval '2 minutes' WHERE id = %(d)s", {"d": ap})
        assert upgrades.advance(db, now=now) == 0          # after the restart it waits for an inventory with RouterBOOT
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT inventory_full_at FROM device WHERE id = %(d)s", {"d": ap})["inventory_full_at"] is None
        _fw_inv(db, tid, ap, "7.20.5", "7.20.5")
        assert upgrades.advance(db, now=now) == 1
        assert [s["status"] for s in _job(db, jid)["steps"]] == ["done", "running"]
        # the firmware command script restarts only on a version difference
        from mtcontroller import routeros
        assert "current-firmware" in routeros.FIRMWARE_BODY and "/system reboot" in routeros.FIRMWARE_TAIL
    finally:
        drop_db(name)


def test_firmware_only_candidates_and_step():
    """A device with current RouterOS and an older RouterBOOT goes into the job as a "firmware only" step."""
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _dev(db, box, tid, sid, "SW1", "10.200.1.2", "sw", "switch", latest="7.19")   # RouterOS current
        ok = _dev(db, box, tid, sid, "SW2", "10.200.1.4", "sw2", "switch", latest="7.19")
        inventory.store(db, tid, sw, {"routerboard": {"current-firmware": "7.15", "upgrade-firmware": "7.19"}}, [])
        inventory.store(db, tid, ok, {"routerboard": {"current-firmware": "7.19", "upgrade-firmware": "7.19"}}, [])
        with tenant_scope(db, tid) as tx:
            c = upgrades.candidates(tx, sid)
        assert [(x["identity"], x["kind"], x["fw_from"], x["fw_to"]) for x in c] == [("sw", "firmware", "7.15", "7.19")]
        assert c[0]["fw_blocked"] is False
        inventory.store(db, tid, sw, {"device_mode": {"mode": "advanced", "routerboard": "false"}}, [], full=False)
        with tenant_scope(db, tid) as tx:
            assert upgrades.candidates(tx, sid)[0]["fw_blocked"] is True
        now = dt.datetime.now(dt.timezone.utc)
        res = upgrades.start(db, tid, sid)
        assert res["steps"][0]["kind"] == "firmware" and res["steps"][0]["fw"] == "7.15 → 7.19"
        assert upgrades.advance(db, now=now) == 1
        fw = _fw_cmd(db, sw)
        assert fw and fw["status"] == "queued" and _cmd(db, sw) is None
        assert upgrades.advance(db, now=now) == 0
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET status = 'done', finished_at = now() WHERE id = %(i)s", {"i": fw["id"]})
            tx.execute("UPDATE device SET last_checkin_at = now() + interval '2 minutes' WHERE id = %(d)s", {"d": sw})
        # after the restart the inventory still shows the old RouterBOOT → step "RouterBOOT did not pass", the job finishes
        assert upgrades.advance(db, now=now) == 0
        _fw_inv(db, tid, sw, "7.15", "7.19")
        assert upgrades.advance(db, now=now) == 1
        st = _job(db, res["job_id"])["steps"][0]
        assert st["status"] == "fw_failed" and "pořád 7.15 → 7.19" in st["message"]
        upgrades.advance(db, now=now)
        assert _job(db, res["job_id"])["status"] == "done"
        # the firmware command failed (the device refused it) → also "RouterBOOT did not pass", not stopping the whole job
        res = upgrades.start(db, tid, sid)
        upgrades.advance(db, now=now)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET status = 'failed', finished_at = now() WHERE device_id = %(d)s AND status = 'queued'", {"d": sw})
        upgrades.advance(db, now=now)
        st = _job(db, res["job_id"])["steps"][0]
        assert st["status"] == "fw_failed" and "device-mode" in st["message"]
        upgrades.advance(db, now=now)
        assert _job(db, res["job_id"])["status"] == "done"
        # without an inventory within 15 min after the restart: done with the note "unverified"
        res = upgrades.start(db, tid, sid)
        upgrades.advance(db, now=now)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET status = 'done', finished_at = now() WHERE device_id = %(d)s AND status = 'queued'", {"d": sw})
            tx.execute("UPDATE device SET last_checkin_at = now() + interval '2 minutes', inventory_full_at = now() - interval '1 hour' WHERE id = %(d)s", {"d": sw})
        assert upgrades.advance(db, now=now + dt.timedelta(minutes=5)) == 0
        assert upgrades.advance(db, now=now + dt.timedelta(minutes=20)) == 1
        st = _job(db, res["job_id"])["steps"][0]
        assert st["status"] == "done" and "neověřen" in st["message"]
        upgrades.advance(db, now=now + dt.timedelta(minutes=20))
        c2 = _login(app)
        v = c2.get(f"/api/admin/tenants/{tid}/sites/{sid}/upgrade").json()
        assert v["candidates"][0]["kind"] == "firmware" and v["candidates"][0]["fw"] == "7.15 → 7.19"
        assert v["auto"]["enabled"] is False and v["auto"]["delay_days"] == 7
    finally:
        drop_db(name)


def test_autoupdate_window_delay_and_schedule():
    from mtcontroller import autoupdate

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _dev(db, box, tid, sid, "GW1", "10.200.1.1", "gw", "gateway")
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.3", "ap", "ap")
        now = dt.datetime.now(dt.timezone.utc)
        wed_night = dt.datetime(2026, 11, 25, 2, 30)     # Wednesday 02:30 local time
        wed_day = dt.datetime(2026, 11, 25, 14, 0)
        assert autoupdate.run(db, now, wed_night) == 0   # without a policy nothing

        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/autoupdate"
        for bad in ({"enabled": True, "days": []}, {"days": [7]}, {"from": "25:00"}, {"from": "02:00", "to": "02:00"},
                    {"delay_days": 99}, {"scheduled": {"at": "2020-01-01T00:00:00Z"}}, {"scheduled": {"at": "x"}}):
            assert c.put(url, json_body=bad).status_code == 400, bad
        r = c.put(url, json_body={"enabled": True, "days": [2], "from": "02:00", "to": "05:00", "delay_days": 7})
        assert r.status_code == 200 and r.json()["enabled"] is True and r.json()["canary"] == 10
        # a window across midnight belongs to the day it starts
        pol = {"days": [2], "from": "22:00", "to": "04:00"}
        assert autoupdate.in_window(pol, dt.datetime(2026, 11, 25, 23, 0)) and autoupdate.in_window(pol, dt.datetime(2026, 11, 26, 3, 0))
        assert not autoupdate.in_window(pol, dt.datetime(2026, 11, 25, 3, 0)) and not autoupdate.in_window(pol, dt.datetime(2026, 11, 26, 23, 0))

        # the version is offered for the first time → 7-day delay: nothing yet, only remembered
        assert autoupdate.run(db, now, wed_night) == 0
        with tenant_scope(db, tid) as tx:
            assert list(autoupdate.get(tx, sid)["seen"]) == ["7.20.5"]
        # after 8 days nothing outside the window, inside the window it starts (from the edge of the network, with a canary)
        later = now + dt.timedelta(days=8)
        assert autoupdate.run(db, later, wed_day) == 0
        assert autoupdate.run(db, later, wed_night) == 1
        with operator_scope(db) as tx:
            job = tx.fetchone("SELECT id, steps, created_by FROM upgrade_job ORDER BY id DESC LIMIT 1")
            acts = [x["action"] for x in tx.fetchall("SELECT action FROM audit_log ORDER BY id")]
        assert [s["label"] for s in job["steps"]] == ["ap", "gw"] and job["steps"][0]["canary"] == 10 and job["created_by"] is None
        assert "site.autoupdate" in acts and "site.autoupdate_run" in acts
        assert autoupdate.run(db, later, wed_night) == 0           # running → not again
        upgrades.cancel(db, tid, job["id"])
        assert autoupdate.run(db, later + dt.timedelta(hours=1), wed_night) == 0   # at most once per 20 h
        v = c.get(f"/api/admin/tenants/{tid}/sites/{sid}/upgrade").json()["auto"]
        assert "automatická aktualizace spuštěna (2 zařízení)" in v["last"]["result"]

        # a one-off scheduled update only for the selected device (automation off)
        at = (now + dt.timedelta(hours=2)).isoformat()
        r = c.put(url, json_body={"enabled": False, "scheduled": {"at": at, "order": [gw]}})
        assert r.status_code == 200 and r.json()["scheduled"]["order"] == [gw]
        assert autoupdate.run(db, now + dt.timedelta(hours=1), wed_day) == 0
        assert autoupdate.run(db, now + dt.timedelta(hours=2, minutes=1), wed_day) == 1
        with operator_scope(db) as tx:
            job = tx.fetchone("SELECT id, steps, created_by FROM upgrade_job ORDER BY id DESC LIMIT 1")
        assert [s["label"] for s in job["steps"]] == ["gw"] and job["created_by"] is not None
        with tenant_scope(db, tid) as tx:
            pol = autoupdate.get(tx, sid)
        assert pol["scheduled"] is None and "naplánovaná aktualizace spuštěna" in pol["last"]["result"]
        upgrades.cancel(db, tid, job["id"])
        # a missed deadline (the controller was not running) does not start
        c.put(url, json_body={"enabled": False, "scheduled": {"at": at}})
        assert autoupdate.run(db, now + dt.timedelta(hours=9), wed_day) == 0
        with tenant_scope(db, tid) as tx:
            pol = autoupdate.get(tx, sid)
        assert pol["scheduled"] is None and "propadla" in pol["last"]["result"]
    finally:
        drop_db(name)


def test_backup_before_upgrade():
    """Before a RouterOS update the configuration backup is downloaded; when it fails, the job stops and the device stays."""
    db, name, settings, box, app, tid, sid = _env()
    try:
        ap = _dev(db, box, tid, sid, "AP1", "10.200.1.3", "ap", "ap", backup=True)
        sw = _dev(db, box, tid, sid, "SW1", "10.200.1.2", "sw", "switch", backup=True)
        res = upgrades.start(db, tid, sid)
        jid = res["job_id"]
        assert all(s.get("backup") for s in res["steps"])
        assert upgrades.advance(db) == 1
        j = _job(db, jid)
        assert j["steps"][0]["status"] == "backup" and _cmd(db, ap) is None   # no upgrade without a backup
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT backup_at FROM device WHERE id = %(d)s", {"d": ap})["backup_at"] is None
        assert upgrades.advance(db) == 0                                        # waits for the backup
        with operator_scope(db) as tx:                                          # the worker downloaded the backup
            tx.execute("UPDATE device SET backup_at = now() + interval '1 second' WHERE id = %(d)s", {"d": ap})
        assert upgrades.advance(db) == 1
        assert upgrades.advance(db) == 1
        assert _cmd(db, ap)["params"]["version"] == "7.20.5" and _job(db, jid)["steps"][0].get("backup_done")
        _finish_cmd(db, ap)
        upgrades.advance(db)
        upgrades.advance(db)
        assert _job(db, jid)["steps"][1]["status"] == "backup"
        # the switch backup fails (the worker records the error and the delay) → stop, the switch is not updated
        with operator_scope(db) as tx:
            tx.execute("""UPDATE device SET backup_error = 'REST timeout', backup_retry_at = now() + interval '1 hour'
                          WHERE id = %(d)s""", {"d": sw})
        upgrades.advance(db)
        j = _job(db, jid)
        assert j["status"] == "stopped" and "záloha" in j["message"] and "REST timeout" in j["message"] and _cmd(db, sw) is None
        # without a backup (option off) goes straight to the command
        jid2 = upgrades.start(db, tid, sid, backup=False)["job_id"]
        upgrades.advance(db)
        assert _cmd(db, sw)["status"] in ("queued", "sent") and _job(db, jid2)["steps"][0]["status"] == "running"
        c = _login(app)
        assert c.post(f"/api/admin/tenants/{tid}/sites/{sid}/upgrade", json_body={"backup": "ano"}).status_code == 400
        assert c.get(f"/api/admin/tenants/{tid}/sites/{sid}/upgrade").json()["candidates"][0]["channel"] == "stable"
    finally:
        drop_db(name)
