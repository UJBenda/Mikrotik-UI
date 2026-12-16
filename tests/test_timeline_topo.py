"""Timeline next to the map: only topology changes, and a busy day is thinned evenly instead of cut off."""
import datetime as dt
import json


def test_thin_keeps_the_whole_day():
    from mtcontroller import timeline

    t0 = dt.datetime(2026, 12, 14, tzinfo=dt.timezone.utc)
    out = [{"at": (t0 + dt.timedelta(minutes=i)).isoformat(), "sev": "info"} for i in range(1440)]
    out[100]["sev"] = "critical"
    out.sort(key=lambda e: e["at"], reverse=True)
    kept = timeline.thin(out, 200)
    assert len(kept) == 200 and kept == sorted(kept, key=lambda e: e["at"], reverse=True)
    hours = {dt.datetime.fromisoformat(e["at"]).hour for e in kept}
    assert hours == set(range(24)), hours                          # formerly only the newest 500 = the evening
    assert any(e["sev"] == "critical" for e in kept)               # a problem is never thinned away
    assert timeline.thin(out[:10], 200) == out[:10]


def test_topology_events_api():
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-hala")
        ap = _adopted(db, box, tid, sid, "AP1", "10.200.1.3", "ap-sklad")
        now = dt.datetime.now(dt.timezone.utc)
        ago = lambda m: now - dt.timedelta(minutes=m)  # noqa: E731
        node = lambda i, lab, par=None, pp=None: {"id": i, "label": lab, "parent": par, "parent_port": pp, "ports": []}  # noqa: E731
        snaps = [
            # baseline (before the window): the AP behind the switch on ether5, a neighbour on the gateway
            (ago(60 * 30), [node(gw, "gw"), node(sw, "sw-hala", gw, "ether2"), node(ap, "ap-sklad", sw, "ether5")],
             [{"parent": gw, "port": "ether8", "label": "tiskarna", "address": "10.0.0.9"}]),
            # the AP reconnected to the gateway through an unmanaged switch (hub-1 has no stable id)
            (ago(90), [node(gw, "gw"), node(sw, "sw-hala", gw, "ether2"), node("hub-1", "Nespravovaný switch (odhad)", gw, "ether3"),
                       node(ap, "ap-sklad", "hub-1")],
             [{"parent": gw, "port": "ether8", "label": "tiskarna", "address": "10.0.0.9"}]),
            # only a port went down (the snapshot changed, the topology did not); the neighbour left
            (ago(30), [node(gw, "gw"), node(sw, "sw-hala", gw, "ether2"), node("hub-2", "Nespravovaný switch (odhad)", gw, "ether3"),
                       node(ap, "ap-sklad", "hub-2")], []),
        ]
        with operator_scope(db) as tx:
            for i, (at, nodes, ext) in enumerate(snaps):
                tx.execute("""INSERT INTO infra_snapshot (tenant_id, site_id, at, sig, data)
                              VALUES (%(t)s, %(s)s, %(a)s, %(g)s, %(d)s)""",
                           {"t": tid, "s": sid, "a": at, "g": str(i) * 40,
                            "d": json.dumps({"nodes": nodes, "externals": ext, "wans": []})})
            for kind, msg, at in (("offline", "zařízení se neozývá", ago(50)), ("cpu_high", "vysoké CPU", ago(40))):
                tx.execute("""INSERT INTO alert (tenant_id, device_id, kind, severity, message, opened_at)
                              VALUES (%(t)s, %(d)s, %(k)s, 'warning', %(m)s, %(a)s)""",
                           {"t": tid, "d": ap, "k": kind, "m": msg, "a": at})
            tx.execute("""INSERT INTO port_event (tenant_id, device_id, at, port, field, old, new)
                          VALUES (%(t)s, %(d)s, %(a)s, 'ether5', 'speed', '1G', '100M')""", {"t": tid, "d": sw, "a": ago(20)})
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/timeline?hours=24&limit=3000"
        ev = c.get(url + "&cats=topo").json()["events"]
        # only the map: the move and the device outage; not the CPU alert, not the port speed, not the hub renumbering
        assert [(e["cat"], e["kind"]) for e in ev] == [("alert", "opened"), ("topo", "moved")], ev
        mv = ev[1]
        assert mv["node"] == "ap-sklad" and mv["device"] == "ap-sklad" and mv["sev"] == "warning"
        assert mv["from"] == "sw-hala · ether5" and mv["to"] == "gw · ether3 ⋯", mv
        assert ev[0]["a"] == "offline"
        # other devices in the map: the neighbour that left
        ev = c.get(url + "&cats=topo,ext").json()["events"]
        x = next(e for e in ev if e["cat"] == "ext")
        assert x["kind"] == "removed" and x["node"] == "tiskarna" and x["via"] == "gw" and x["port"] == "ether8"
        # with the alerts category the map alerts are not repeated
        ev = c.get(url + "&cats=topo,alert").json()["events"]
        assert sum(1 for e in ev if e["cat"] == "alert") == 2
        # device filter: the change concerns the AP and its new parent
        assert [e["kind"] for e in c.get(url + f"&cats=topo&device={gw}").json()["events"]] == ["moved"]
        assert c.get(url + "&cats=topo&device=" + sw).json()["events"] == []
    finally:
        drop_db(name)
