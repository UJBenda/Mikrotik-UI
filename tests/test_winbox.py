"""WinBox through the controller: temporary user on the device, relay only from the requester's address, session end."""

import asyncio
import datetime as dt

import pytest
from helpers import drop_db
from test_flow import _login
from test_modules import _adopted, _env

from mtcontroller import winbox, wbrelay
from mtcontroller.db import operator_scope, tenant_scope


class FakeApi:
    def __init__(self, log, clock=None):
        self.log, self.users, self.sched = log, {}, {}
        self.clock = clock or {"date": "2026-12-05", "time": "20:10:00"}

    def get(self, path, **params):
        self.log.append(("GET", path, params))
        if path == "/system/clock":
            return self.clock
        store = self.users if path == "/user" else self.sched
        return [{".id": f"*{i}", "name": n} for i, n in enumerate(store) if n == params.get("name")]

    def put(self, path, body):
        self.log.append(("PUT", path, body))
        (self.users if path == "/user" else self.sched)[body["name"]] = body
        return {}

    def delete(self, path):
        self.log.append(("DELETE", path, None))
        store = self.users if path.startswith("/user") else self.sched
        idx = int(path.rsplit("*", 1)[1])
        store.pop(list(store)[idx])
        return {}

    def close(self):
        pass


def test_clock_and_settings():
    assert winbox.device_clock_plus({"date": "2026-12-05", "time": "22:30:00"}, dt.timedelta(hours=4, minutes=5)) == ("2026-12-06", "02:35:00")
    assert winbox.device_clock_plus({"date": "dec/31/2026", "time": "23:00:00"}, dt.timedelta(hours=2)) == ("jan/01/2027", "01:00:00")
    with pytest.raises(winbox.ServiceError):
        winbox.device_clock_plus({"date": "?", "time": "1"}, dt.timedelta(hours=1))
    assert winbox.validate({})["enabled"] is False                       # off by default
    with pytest.raises(winbox.ServiceError):
        winbox.validate({"session_min": 600, "max_hours": 4})
    with pytest.raises(winbox.ServiceError):
        winbox.validate({"port_from": 40050, "port_to": 40000})


def test_winbox_session_flow():
    db, name, settings, box, app, tid, sid = _env()
    log = []
    api = FakeApi(log)
    orig = winbox.device_api
    winbox.device_api = lambda tx, box, d, timeout=10.0: api
    try:
        dev = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/devices/{dev}/winbox"
        # vypnuto → nejde
        assert c.get(url).json()["enabled"] is False
        r = c.post(url, json_body={"reason": "kontrola VPN"})
        assert r.status_code == 400 and "vypnutý" in r.json()["detail"]
        assert c.put("/api/admin/system/winbox", json_body={"enabled": True, "port_from": 40000, "port_to": 40001}).status_code == 200
        # not without a reason
        assert c.post(url, json_body={"reason": ""}).status_code == 400
        r = c.post(url, json_body={"reason": "kontrola VPN"})
        assert r.status_code == 200, r.text
        s = r.json()
        assert s["port"] == 40000 and s["grp"] == "full" and len(s["password"]) == 20 and s["connect"].endswith(":40000")
        user = s["username"]
        assert winbox.routeros.WINBOX_USER_RE.match(user)
        u = api.users[user]
        assert u["address"] == f"{settings.tunnel.controller_ip}/32" and u["group"] == "full" and u["password"] == s["password"]
        sch = api.sched[user]
        assert sch["start-date"] == "2026-12-06" and sch["start-time"] == "00:15:00" and "mtc" in sch["comment"]
        # the password in the DB only sealed; not in the audit nor in the list
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT ciphertext FROM winbox_session")
            assert s["password"].encode() not in bytes(row["ciphertext"])
            assert not tx.fetchone("SELECT 1 FROM audit_log WHERE after::text LIKE %(p)s", {"p": "%" + s["password"] + "%"})
            assert tx.fetchone("SELECT 1 FROM audit_log WHERE action = 'winbox.open' AND after->>'reason' = 'kontrola VPN'")
        st = c.get(url).json()
        assert st["mine"] == s["id"] and "password" not in st["live"][0]
        # opening the same user again = the same session
        assert c.post(url, json_body={"reason": "znovu"}).json()["id"] == s["id"]
        assert c.get(f"/api/admin/tenants/{tid}/winbox/{s['id']}").json()["password"] == s["password"]
        # extension up to max
        r = c.post(f"/api/admin/tenants/{tid}/winbox/{s['id']}/extend")
        assert r.status_code == 200
        # a second device gets another port; a third one no more (range of 2 ports)
        dev2 = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        r = c.post(f"/api/admin/tenants/{tid}/devices/{dev2}/winbox", json_body={"reason": "switch sw"})
        assert r.status_code == 200 and r.json()["port"] == 40001, r.text
        dev3 = _adopted(db, box, tid, sid, "SW2", "10.200.1.3", "sw2")
        r = c.post(f"/api/admin/tenants/{tid}/devices/{dev3}/winbox", json_body={"reason": "switch sw2"})
        assert r.status_code == 400 and "obsazené" in r.json()["detail"]
        # end: user and safety net gone, password deleted, backup requested
        assert c.delete(f"/api/admin/tenants/{tid}/winbox/{s['id']}").json()["ok"]
        assert user not in api.users and user not in api.sched
        with operator_scope(db) as tx:
            r = tx.fetchone("SELECT status, close_reason, ciphertext FROM winbox_session WHERE id = %(i)s", {"i": s["id"]})
            assert r["status"] == "closed" and r["close_reason"] == "manual" and r["ciphertext"] is None
            assert tx.fetchone("SELECT backup_at FROM device WHERE id = %(d)s", {"d": dev})["backup_at"] is None
            assert tx.fetchone("SELECT 1 FROM audit_log WHERE action = 'winbox.closed'")
        assert "password" not in c.get(f"/api/admin/tenants/{tid}/winbox/{s['id']}").json()
        # expired session: the worker ends it
        with operator_scope(db) as tx:
            tx.execute("UPDATE winbox_session SET expires_at = now() - interval '1 minute' WHERE status = 'open'")
        assert winbox.reap(db, box) == 1 and not api.users
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT close_reason FROM winbox_session WHERE device_id = %(d)s", {"d": dev2})["close_reason"] == "expired"
    finally:
        winbox.device_api = orig
        drop_db(name)


def test_relay_only_from_allowed_ip():
    async def echo(r, w):
        while data := await r.read(100):
            w.write(data)
            await w.drain()
        w.close()

    class R(wbrelay.Relay):
        def __init__(self, sessions):
            super().__init__(None)
            self._s = sessions

        def sessions(self):
            return self._s

        def touch(self, ids):
            self.touched = ids

    async def go():
        dev = await asyncio.start_server(echo, "127.0.0.1", 0)
        dport = dev.sockets[0].getsockname()[1]
        orig = wbrelay.WINBOX_PORT
        wbrelay.WINBOX_PORT = dport
        try:
            probe = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
            rport = probe.sockets[0].getsockname()[1]
            probe.close()
            await probe.wait_closed()
            rel = R([{"id": "s1", "port": rport, "allow_ip": "127.0.0.1", "target": "127.0.0.1"}])
            await rel.sync()
            r, w = await asyncio.open_connection("127.0.0.1", rport)
            w.write(b"winbox")
            await w.drain()
            assert await asyncio.wait_for(r.read(100), 3) == b"winbox"
            assert rel.conns["s1"]
            # another allowed address: the connection closes at once
            rel.meta["s1"]["allow_ip"] = "192.0.2.9"
            r2, w2 = await asyncio.open_connection("127.0.0.1", rport)
            assert await asyncio.wait_for(r2.read(100), 3) == b""
            # the session ended: the port and the running connection gone
            rel._s = []
            await rel.sync()
            assert await asyncio.wait_for(r.read(100), 3) == b""
            with pytest.raises(OSError):
                await asyncio.open_connection("127.0.0.1", rport)
        finally:
            wbrelay.WINBOX_PORT = orig
            dev.close()

    asyncio.run(go())
