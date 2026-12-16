"""Port history (Port Time Machine): changes between inventories."""

import copy
import time

from helpers import drop_db
from test_flow import _login
from test_portcfg import INV, _setup

from mtcontroller import inventory, porthistory


def _inv():
    inv = copy.deepcopy(INV)
    for i in inv["interfaces"]:
        i.update({"running": "true", "link-downs": "0"})
    inv["ethernet_monitor"] = [{"name": "ether1", "status": "link-ok", "rate": "1Gbps", "full-duplex": "true"}]
    inv["neighbors"] = [{"interface": "ether1,bridge", "identity": "core-gw"}]
    return inv


def test_diff():
    a, b = _inv(), _inv()
    b["interfaces"][1]["running"] = "false"                       # ether2 dole
    b["interfaces"][3]["link-downs"] = "3"                        # ether4 dropped three times, but is up
    b["ethernet_monitor"][0]["rate"] = "100Mbps"
    b["ethernet"][2]["poe-out"] = "off"
    b["bridge_ports"][2]["pvid"] = "10"
    b["bridge_vlans"][0]["tagged"] = "ether1,bridge,ether3"
    b["neighbors"] = []
    ev = {(e["port"], e["field"]): e for e in porthistory.diff(a, b)}
    assert set(ev) == {("ether2", "link"), ("ether4", "flaps"), ("ether1", "rate"), ("ether3", "poe"),
                       ("ether3", "pvid"), ("ether3", "tagged"), ("ether1", "neighbor")}
    assert ev[("ether4", "flaps")]["new"] == "3" and ev[("ether3", "tagged")]["new"] == "10,40"
    assert porthistory.describe(ev[("ether1", "neighbor")]) == "soused odpojen (core-gw)"
    assert porthistory.describe(ev[("ether1", "rate")]) == "rychlost: 1Gbps → 100Mbps"
    # a section missing in one of the inventories (REST outage) → no false changes
    c = _inv()
    del c["neighbors"], c["ethernet_monitor"]
    assert porthistory.diff(a, c) == [] and porthistory.diff({}, a) == []


def test_store_and_api():
    db, name, settings, box, app, tid, sw = _setup()  # first inventory (INV) without running → links down
    try:
        inventory.store(db, tid, sw, _inv(), [])      # second: links up
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/devices/{sw}"
        h = c.get(base + "/port-history?days=7").json()
        assert {(e["port"], e["text"]) for e in h["events"]} >= {("ether1", "linka nahoře"), ("ether5", "linka nahoře")}
        one = c.get(base + "/port-history?port=ether3").json()["events"]
        assert one and all(e["port"] == "ether3" for e in one)
        assert c.get(base + "/ports/ether3").json()["history"][0]["text"] == "linka nahoře"
        inventory.store(db, tid, sw, _inv(), [])      # unchanged → nothing new
        assert len(c.get(base + "/port-history").json()["events"]) == len(h["events"])
        inventory.retention(db, event_days=0)
        assert c.get(base + "/port-history").json()["events"] == []
    finally:
        drop_db(name)


def test_ports_at():
    """Port state in the past: history goes back from the present to time T; clients by sessions and moves."""
    from datetime import datetime, timedelta, timezone
    from urllib.parse import quote

    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sw = _setup()      # first inventory: links down
    try:
        inventory.store(db, tid, sw, _inv(), [])          # second: links up, ether1 1 Gb/s
        c = _login(app)
        with operator_scope(db) as tx:
            sid = str(tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": sw})["site_id"])
            # the changes came just now; the client was on ether3 from 3 h ago until a few seconds ago
            tx.execute("""INSERT INTO client_session (tenant_id, site_id, mac, wifi, device, port, started_at, ended_at)
                          VALUES (%(t)s, %(s)s, 'AA:BB:CC:00:00:01', false, 'x', 'ether9', now() - interval '3 hours', now() - interval '5 seconds')""",
                       {"t": tid, "s": sid})
            tx.execute("""INSERT INTO client_move (tenant_id, site_id, mac, device_id, port, at)
                          VALUES (%(t)s, %(s)s, 'AA:BB:CC:00:00:01', %(d)s, 'ether3', now() - interval '3 hours')""",
                       {"t": tid, "s": sid, "d": sw})
        url = f"/api/admin/tenants/{tid}/sites/{sid}/ports/at?t="
        iso = lambda h: quote((datetime.now(timezone.utc) - timedelta(hours=h)).isoformat())
        past = c.get(url + iso(0.1)).json()               # 6 min ago: the changes had not happened yet → links down, no speed
        assert past["ports"][sw]["ether1"]["running"] is False and past["ports"][sw]["ether5"]["running"] is False
        assert [x["mac"] for x in past["clients"][sw]["ether3"]] == ["AA:BB:CC:00:00:01"] and past["since"]
        time.sleep(1.1)
        recent = c.get(url + iso(0)).json()               # now: after the changes, the client already disconnected
        assert recent["ports"] == {} and recent["clients"] == {}
        assert c.get(url + "nesmysl").status_code == 400
    finally:
        drop_db(name)


def test_bond_and_trunk_neighbors():
    a, b = _inv(), _inv()
    # ether2 goes into a bond: bond1 is in the bridge, VLAN and STP role are taken from the bond → only a "bond" change
    for x in (a, b):
        x["bonds"] = [{"name": "bond1", "slaves": "ether4"}]
        x["stp_ports"] = [{"interface": "ether2", "role": "root-port"}, {"interface": "bond1", "role": "root-port"}]
    bp2 = next(p for p in a["bridge_ports"] if p["interface"] == "ether2")
    b["bonds"][0]["slaves"] = "ether2,ether4"
    b["bridge_ports"] = [p for p in b["bridge_ports"] if p["interface"] != "ether2"] + [{**bp2, "interface": "bond1"}]
    for v in b["bridge_vlans"]:
        v["tagged"] = ",".join("bond1" if m == "ether2" else m for m in str(v.get("tagged") or "").split(",") if m)
    b["stp_ports"] = [{"interface": "bond1", "role": "root-port"}]
    ev = [e for e in porthistory.diff(a, b) if e["port"] == "ether2"]
    assert [e["field"] for e in ev] == ["bond"] and porthistory.describe(ev[0]) == "port přidán do bondu bond1"
    # the uplink sees the whole L2 domain: changes of a long neighbour list are not recorded
    many = [{"interface": "ether1", "identity": f"sw{i}"} for i in range(6)]
    c, d = _inv(), _inv()
    c["neighbors"], d["neighbors"] = many, many[:5] + [{"interface": "ether1", "identity": "ap9"}]
    assert not [e for e in porthistory.diff(c, d) if e["field"] == "neighbor"]
    # description of neighbour changes: only what appeared and disappeared, long lists shortened
    e = {"field": "neighbor", "old": "a, b", "new": "b, c, d, e, f"}
    assert porthistory.describe(e) == "přibyli sousedé c, d, e +1, zmizeli a"
    assert porthistory.describe({"field": "neighbor", "old": "", "new": "a, b, c, d, e"}) == "port vidí 5 sousedů (a, b, c +2)"
