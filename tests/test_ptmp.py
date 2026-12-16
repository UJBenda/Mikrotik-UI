"""Point-to-multipoint (ptmp.py): channels per transmitter, transmitter clients, client outage, map, backbone outside the Wi-Fi plan."""
from __future__ import annotations

import copy

from helpers import drop_db
from test_extdev import AP_MAC, STA_MAC, _fake_device, _lan, _row, status
from test_flow import _login
from test_modules import _adopted, _env

from mtcontroller import alerts, extdev, infra, ptmp, wifi
from mtcontroller.db import operator_scope, tenant_scope

STA2 = "68:D7:9A:BE:0A:E2"


def multi(stations=(STA_MAC, STA2), mode="ap-ptmp", freq=5180):
    """airOS AP with two stations (PtMP)."""
    st = status("ap", freq=freq)
    one = st["wireless"]["sta"][0]
    out = []
    for i, m in enumerate(stations):
        x = copy.deepcopy(one)
        x["mac"] = m
        x["remote"]["hostname"] = ["Kulna", "Dilna", "Domek"][i]
        x["remote"]["ipaddr"] = [f"192.168.93.{60 + i}"]
        out.append(x)
    st["wireless"]["sta"] = out
    st["wireless"]["mode"] = mode
    st["wireless"]["count"] = len(out)
    return st


def test_channels_per_transmitter():
    b = extdev.build([_row("a", multi())])
    assert len(b["links"]) == 2 and not any(f["code"] == "channel" for f in b["findings"])   # clients of one AP do not interfere
    other = _row("c", status("ap", name="Kravin-AP", essid="KRtoCL", own="B4:FB:E4:68:AF:C5", peer="68:D7:9A:BE:0C:E0",
                             peer_name="Statek-CL"), address="192.168.93.52")
    b = extdev.build([_row("a", multi()), other])
    assert [f["code"] for f in b["findings"]].count("channel") == 1                           # two transmitters = one report


def test_role_and_lost():
    rl = {"ext:x": {"role": "auto"}}
    assert ptmp.ap_role("ext:x", rl, {"mode": "ap", "ptp": True}, 1) == "ptp"
    assert ptmp.ap_role("ext:x", rl, {"mode": "ap", "ptp": True}, 2) == "ptmp_ap"           # PtP with two clients
    assert ptmp.ap_role("ext:x", rl, {"mode": "ap", "ptp": False}, 1) == "ptmp_ap"
    assert ptmp.ap_role("ext:x", {"ext:x": {"role": "ptp"}}, {"mode": "ap"}, 3) == "ptp"     # the chosen mode takes precedence
    v = {"aps": [{"ref": "ext:x", "name": "Dvůr", "role": "ptmp_ap", "lost_min": 5, "stations": [
        {"mac": "A", "sta_name": "Kůlna", "connected": True, "ago_min": 0},
        {"mac": "B", "sta_name": "Dílna", "connected": False, "ago_min": 12},
        {"mac": "C", "sta_name": "Domek", "connected": False, "ago_min": 3},
        {"mac": "D", "sta_name": "Nový", "connected": False, "ago_min": None}]}], "radios": [], "roles": {}}
    assert [x["sta"]["sta_name"] for x in ptmp.lost(v)] == ["Dílna"]
    v["aps"][0]["role"] = "ptp"
    assert ptmp.lost(v) == []


def test_backbone_radios_out_of_wifi_plan():
    devs = [{"id": "d1", "identity": "ap1"}]
    invs = {"d1": {"wifi": [{"name": "wifi1", "configuration.mode": "ap", "channel.frequency": "5180", "ssid": "firma",
                             "running": "true", "disabled": "false"},
                            {"name": "wifi2", "configuration.mode": "ap", "channel.frequency": "5180", "ssid": "ptmp",
                             "running": "true", "disabled": "false"}]}}
    w = wifi.site_wifi(devs, invs, {("d1", "wifi2")})
    flags = {r["interface"]: r["backbone"] for r in w["radios"]}
    assert flags == {"wifi1": False, "wifi2": True}
    assert all(i.get("interface") != "wifi2" for i in (w["channel_plan"] or {}).get("items") or [])


def test_ptmp_flow_api_alerts_and_map(monkeypatch):
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-mlyn")
        _lan(db, tid, sw)
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, device_id, device, port, last_seen)
                          VALUES (%(t)s, %(s)s, %(m)s, %(d)s, 'sw-mlyn', 'ether5', now())""", {"t": tid, "s": sid, "m": AP_MAC, "d": sw})
        states = {"192.168.93.50": multi()}
        _fake_device(monkeypatch, states)
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/sites/{sid}"
        body = {"kind": "airos", "address": "192.168.93.50", "username": "dohled", "password": "tajne-heslo"}
        fp = c.post(base + "/ext/probe", json_body=body).json()["fingerprint"]
        eid = c.post(base + "/ext", json_body={**body, "fingerprint": fp}).json()["id"]
        assert extdev.poll(db, box, force=True) == 1
        ref = f"ext:{eid}"
        v = c.get(base + "/ptmp").json()
        ap = next(a for a in v["aps"] if a["ref"] == ref)
        assert ap["role"] == "ptmp_ap" and [s["sta_name"] for s in ap["stations"]] == ["Dilna", "Kulna"]
        assert all(s["connected"] for s in ap["stations"])
        # map: one transmitter node, two clients under it
        with tenant_scope(db, tid) as tx:
            mv, tv = infra.site_view(tx, sid), infra.topology_view(tx, sid)
        apn = next(n for n in mv["nodes"] if (n.get("xt") or {}).get("ptmp"))
        assert apn["label"] == "MLtoKR · PtMP" and apn["parent"] == sw
        sts = [n for n in mv["nodes"] if n.get("parent") == apn["id"]]
        assert sorted(n["label"] for n in sts) == ["Dilna", "Kulna"] and all(n["xt"]["type"] == "sta" for n in sts)
        assert sum(1 for n in tv["nodes"] if (n.get("xt") or {}).get("type") == "sta") == 2
        # a client drops: alert after lost_min
        states["192.168.93.50"] = multi(stations=(STA_MAC,))
        assert extdev.poll(db, box, force=True) == 1
        with operator_scope(db) as tx:
            assert not [a for a in alerts.conditions(tx) if a.kind == "ptmp_lost"]
            tx.execute("UPDATE wstation SET last_seen = now() - interval '7 minutes' WHERE sta_mac = %(m)s", {"m": STA2})
            lost = [a for a in alerts.conditions(tx) if a.kind == "ptmp_lost"]
        assert len(lost) == 1 and "Dilna odpadl od vysílače MICH-AP-MLYN" in lost[0].message
        # longer tolerance: nothing
        assert c.put(base + "/ptmp/role", json_body={"ref": ref, "role": "ptmp_ap", "lost_min": 30}).status_code == 200
        with operator_scope(db) as tx:
            assert not [a for a in alerts.conditions(tx) if a.kind == "ptmp_lost"]
        # manual client and removal; invalid inputs
        r = c.post(base + "/ptmp/stations", json_body={"ap_ref": ref, "mac": "aa:bb:cc:00:11:22", "name": "Domek"})
        assert r.status_code == 201, r.text
        ap = next(a for a in c.get(base + "/ptmp").json()["aps"] if a["ref"] == ref)
        dom = next(s for s in ap["stations"] if s["name"] == "Domek")
        assert dom["manual"] and not dom["connected"] and dom["last_seen"] is None
        assert c.post(base + "/ptmp/stations", json_body={"ap_ref": ref, "mac": "xx"}).status_code == 400
        assert c.post(base + "/ptmp/stations", json_body={"ap_ref": "ext:" + "0" * 36}).status_code in (400, 404)
        assert c.delete(base + f"/ptmp/stations?ap_ref={ref}&mac=AA:BB:CC:00:11:22").status_code == 200
        assert c.put(base + "/ptmp/role", json_body={"ref": ref, "role": "nic"}).status_code == 400
        assert c.put(base + "/ptmp/role", json_body={"ref": "dev:" + "0" * 36 + ":wlan1", "role": "ptp"}).status_code == 404
        # chosen PtP mode: the map draws ordinary links
        c.put(base + "/ptmp/role", json_body={"ref": ref, "role": "ptp"})
        with tenant_scope(db, tid) as tx:
            mv = infra.site_view(tx, sid)
        assert not any((n.get("xt") or {}).get("ptmp") for n in mv["nodes"])
        with operator_scope(db) as tx:
            acts = [a["action"] for a in tx.fetchall("SELECT action FROM audit_log WHERE action LIKE 'wradio.%%' ORDER BY id")]
        assert acts == ["wradio.role", "wradio.station_add", "wradio.station_remove", "wradio.role"]
    finally:
        drop_db(name)
