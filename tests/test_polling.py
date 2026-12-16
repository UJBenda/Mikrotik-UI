"""Polling intervals: separate traffic polling, load watching, site settings."""
from __future__ import annotations

from helpers import drop_db
from mtcontroller import polling
from mtcontroller.db import operator_scope
from mtcontroller.worker import __main__ as worker
from test_flow import _login
from test_modules import _adopted, _env


class Api:
    def __init__(self, rx=1000):
        self.calls, self.rx = [], rx

    def request(self, method, path, body=None, params=None):
        self.calls.append((method, path, params))
        return [{"name": "ether1", "type": "ether", "running": "true", "rx-byte": str(self.rx), "tx-byte": "5"},
                {"name": "lo", "type": "loopback", "rx-byte": "1"}]


def test_slow_reason():
    assert polling.slow_reason(200, 30, "12") is None and polling.slow_reason(200, 30, None) is None
    assert "procesor" in polling.slow_reason(200, 30, "95")
    assert "trvalo 8.0 s" in polling.slow_reason(8000, 30, "10")
    assert polling.slow_reason(8000, 60, "10") is None


def test_traffic_is_read_separately_only_when_faster_than_inventory(monkeypatch):
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "S1", "10.200.1.9", "sw")
        api = Api()
        monkeypatch.setattr("mtcontroller.services.device_api", lambda tx, box, d: api)
        n = lambda: operator_scope(db).__enter__().fetchone("SELECT count(*) AS n FROM interface_sample")["n"]
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET inventory_at = now() - interval '2 minutes', last_checkin_at = now(), last_status = %(s)s", {"s": {"cpu": "7"}})
        assert worker.poll_traffic(db, box) == 0 and api.calls == []            # default 5/5 min: traffic goes with the inventory
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/polling"
        v = c.get(url).json()
        assert (v["traffic_s"], v["inventory_min"], v["separate"], v["reads_per_hour"]) == (300, 5, False, 12)
        assert c.put(url, json_body={"traffic_s": 45, "inventory_min": 5}).status_code == 400
        assert c.put(url, json_body={"traffic_s": 30, "inventory_min": 7}).status_code == 400
        v = c.put(url, json_body={"traffic_s": 30, "inventory_min": 10}).json()
        assert v["separate"] and v["reads_per_hour"] == 6 + 120
        assert worker.poll_traffic(db, box) == 1
        assert api.calls == [("GET", "/interface", {".proplist": polling.TRAFFIC_PROPLIST})]
        assert worker.poll_traffic(db, box) == 0                                 # the interval has not elapsed yet
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM interface_sample WHERE name = 'ether1'")["n"] == 1
            assert tx.fetchone("SELECT count(*) AS n FROM interface_sample WHERE name = 'lo'")["n"] == 0
            assert tx.fetchone("SELECT traffic_ms FROM device")["traffic_ms"] is not None
            # a busy device: the next poll drops it out of the more frequent mode
            tx.execute("UPDATE device SET traffic_at = now() - interval '1 minute', last_status = %(s)s", {"s": {"cpu": "97"}})
        assert worker.poll_traffic(db, box) == 1
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET traffic_at = now() - interval '1 minute'")
        assert worker.poll_traffic(db, box) == 0
        d = c.get(url).json()["devices"][0]
        assert d["slowed"] and "procesor zařízení je na 97" in d["why"] and d["cpu"] == 97
        # a new setting gives the device a new chance; audit written
        assert c.put(url, json_body={"traffic_s": 60, "inventory_min": 5}).json()["devices"][0]["slowed"] is False
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'site.polling'")["n"] == 2
            # the inventory follows the site interval
            tx.execute("UPDATE site SET poll_inventory_min = 10")
            tx.execute("UPDATE device SET inventory_at = now() - interval '7 minutes', inventory_full_at = now()")
            due = lambda: len(worker._due(db, box, "inventory_at IS NULL OR inventory_at < now() - make_interval(mins => coalesce("
                                                   "(SELECT s.poll_inventory_min FROM site s WHERE s.id = device.site_id), 5))", 10))
        assert due() == 0
    finally:
        drop_db(name)
