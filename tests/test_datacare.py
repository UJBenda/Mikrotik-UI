"""Traffic collection settings (retention, privacy) and cleaning site data."""
from __future__ import annotations

import ipaddress

import pytest

from helpers import drop_db
from mtcontroller import datacare, flow
from mtcontroller.db import operator_scope, tenant_scope
from mtcontroller.services import ServiceError
from test_flow import _login
from test_modules import _adopted, _env


def test_flow_conf_clean_and_net_mode():
    c = flow.conf({"keep_5min_hours": 12, "keep_days": 9999, "audit_views": False,
                   "nets": [{"cidr": "192.168.40.7/24", "mode": "off"}, {"cidr": "x", "mode": "off"}, {"cidr": "10.0.0.0/8", "mode": "?"}]}, 30)
    assert c == {"keep_5min_hours": 12, "keep_days": 30, "audit_views": False, "nets": [{"cidr": "192.168.40.0/24", "mode": "off"}]}
    assert flow.conf(None, 14) == {"keep_5min_hours": 48, "keep_days": 14, "audit_views": True, "nets": []}
    assert flow.clean_conf({"keep_days": 90, "nets": [{"cidr": "192.168.40.1/24", "mode": "no_peers"}]}) == \
        {"keep_days": 90, "nets": [{"cidr": "192.168.40.0/24", "mode": "no_peers"}]}
    for bad in ({"keep_days": 0}, {"keep_5min_hours": 500}, {"audit_views": 1}, {"nets": [{"cidr": "nic", "mode": "off"}]},
                {"nets": [{"cidr": "10.0.0.0/8", "mode": "smazat"}]}, {"cizí": 1}, [],
                {"nets": [{"cidr": "10.0.0.0/8", "mode": "off"}, {"cidr": "10.0.0.1/8", "mode": "off"}]}):
        with pytest.raises(ServiceError):
            flow.clean_conf(bad)
    nets = [(ipaddress.ip_network("192.168.40.0/24"), "no_peers"), (ipaddress.ip_network("192.168.40.128/25"), "off"),
            (ipaddress.ip_network("fd00::/8"), "off")]
    assert flow.net_mode(nets, "192.168.40.5") == "no_peers" and flow.net_mode(nets, "192.168.40.200") == "off"
    assert flow.net_mode(nets, "192.168.10.5") is None and flow.net_mode(nets, "fd00::1") == "off" and flow.net_mode([], "1.1.1.1") is None


def test_settings_api_retention_audit_and_purge():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/sites/{sid}"
        v = c.get(base + "/flow-conf").json()
        assert v["settings"]["keep_5min_hours"] == 48 and v["settings"]["audit_views"] is True and v["modes"] == ["no_peers", "off"]
        assert c.put(base + "/flow-conf", json_body={"keep_days": 0}).status_code == 400
        v = c.put(base + "/flow-conf", json_body={"keep_days": 3, "keep_5min_hours": 6,
                                                  "nets": [{"cidr": "192.168.40.0/24", "mode": "off"}]}).json()
        assert v["settings"]["keep_days"] == 3 and v["settings"]["nets"] == [{"cidr": "192.168.40.0/24", "mode": "off"}]
        with tenant_scope(db, tid) as tx:
            ins = lambda ago_h, client: tx.execute(
                """INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up, bytes_down, flows)
                   VALUES (%(t)s, %(s)s, %(d)s, date_trunc('hour', now()) - make_interval(hours => %(a)s::int), %(c)s::inet,
                           '1.1.1.1', 6, 443, 10, 20, 1)""", {"t": tid, "s": sid, "d": gw, "a": ago_h, "c": client})
            ins(1, "192.168.10.5"); ins(24 * 5, "192.168.10.5"); ins(24 * 40, "192.168.10.5")
            tx.execute("""INSERT INTO flow_5min (tenant_id, site_id, device_id, at, client, bytes_up, bytes_down, flows)
                          VALUES (%(t)s, %(s)s, %(d)s, now() - interval '10 hours', '192.168.10.5', 1, 1, 1),
                                 (%(t)s, %(s)s, %(d)s, now() - interval '1 hour', '192.168.10.5', 1, 1, 1)""", {"t": tid, "s": sid, "d": gw})
            tx.execute("""INSERT INTO device_log (tenant_id, device_id, severity, topics, message, at)
                          VALUES (%(t)s, %(d)s, 6, 'system', 'starý', now() - interval '20 days'),
                                 (%(t)s, %(d)s, 6, 'system', 'nový', now())""", {"t": tid, "d": gw})
        # cleanup by the site settings: hourly 3 days, five-minute 6 hours
        assert flow.retention(db, 30) == 2
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM flow_5min")["n"] == 1
        # viewing a client's traffic goes to the audit until the site disables it
        url = base + "/traffic?hours=24&client=192.168.10.5"
        assert c.get(url).json()["retention_days"] == 3 and c.get(base + "/traffic?hours=24").status_code == 200
        c.put(base + "/flow-conf", json_body={"audit_views": False})
        c.get(url)
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'flow.view_client'")["n"] == 1
        # data cleanup: overview, deletion by age, everything; audit
        ov = {x["type"]: x for x in c.get(base + "/data").json()["types"]}
        assert ov["flow"]["rows"] == 2 and ov["device_log"]["rows"] == 2 and ov["device_log"]["oldest"] and ov["alerts"]["rows"] == 0
        assert set(ov) == set(datacare.TYPES)
        assert c.post(base + "/data/purge", json_body={"type": "device_log", "older_than_days": 7}).json() == {"type": "device_log", "deleted": 1}
        assert c.post(base + "/data/purge", json_body={"type": "flow", "older_than_days": 0}).json()["deleted"] == 2
        assert c.post(base + "/data/purge", json_body={"type": "audit", "older_than_days": 0}).status_code == 400
        assert c.post(base + "/data/purge", json_body={"type": "flow", "older_than_days": -1}).status_code == 400
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'site.data_purge'")["n"] == 2
            assert tx.fetchone("SELECT count(*) AS n FROM device_log")["n"] == 1
    finally:
        drop_db(name)
