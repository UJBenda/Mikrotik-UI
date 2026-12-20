"""Restart windows: an update or reboot ordered from the controller does not flood the timeline and opens no alerts."""
import datetime as dt
import json


def test_restart_window_hides_what_the_restart_caused():
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller import alerts, restartwin
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-hala")
        ap = _adopted(db, box, tid, sid, "AP1", "10.200.1.3", "ap-sklad")
        now = dt.datetime.now(dt.timezone.utc)
        ago = lambda m: now - dt.timedelta(minutes=m)  # noqa: E731
        node = lambda i, lab, par=None, pp=None: {"id": i, "label": lab, "parent": par, "parent_port": pp, "ports": []}  # noqa: E731
        with operator_scope(db) as tx:
            # the settled map: gw · ether2 → sw-hala · ether5 → ap-sklad
            for d, par, pp in ((gw, None, None), (sw, gw, "ether2"), (ap, sw, "ether5")):
                tx.execute("""INSERT INTO infra_state (device_id, tenant_id, pinned, parent, parent_port)
                              VALUES (%(d)s, %(t)s, true, %(p)s, %(pp)s)""", {"d": d, "t": tid, "p": par, "pp": pp})
            # the switch is updated: the command went out 10 minutes ago
            tx.execute("""INSERT INTO device_command (tenant_id, device_id, kind, params, status, sent_at)
                          VALUES (%(t)s, %(d)s, 'upgrade', %(p)s, 'done', %(a)s)""",
                       {"t": tid, "d": sw, "p": json.dumps({"version": "7.20.6"}), "a": ago(10)})
            pe = lambda d, port, new, at: tx.execute(  # noqa: E731
                """INSERT INTO port_event (tenant_id, device_id, at, port, field, old, new)
                   VALUES (%(t)s, %(d)s, %(a)s, %(p)s, 'link', %(o)s, %(n)s)""",
                {"t": tid, "d": d, "a": at, "p": port, "o": "up" if new == "down" else "down", "n": new})
            pe(sw, "ether5", "down", ago(9))      # the switch's own ports
            pe(sw, "ether5", "up", ago(6))
            pe(gw, "ether2", "down", ago(9))      # the gateway's port towards the switch
            pe(gw, "ether2", "up", ago(6))
            pe(ap, "ether1", "down", ago(8))      # the AP below the switch
            pe(gw, "ether9", "down", ago(8))      # an unrelated port of the gateway: stays
            pe(sw, "ether7", "down", ago(45))     # before the window: stays
            # the map "moved" the AP in the middle of the restart, and an offline alert from the restart
            for i, (at, nodes) in enumerate((
                    (ago(60), [node(gw, "gw"), node(sw, "sw-hala", gw, "ether2"), node(ap, "ap-sklad", sw, "ether5")]),
                    (ago(7), [node(gw, "gw"), node(sw, "sw-hala", gw, "ether2"), node(ap, "ap-sklad", gw, "ether3")]))):
                tx.execute("""INSERT INTO infra_snapshot (tenant_id, site_id, at, sig, data)
                              VALUES (%(t)s, %(s)s, %(a)s, %(g)s, %(d)s)""",
                           {"t": tid, "s": sid, "a": at, "g": str(i) * 40,
                            "d": json.dumps({"nodes": nodes, "externals": [], "wans": []})})
            tx.execute("""INSERT INTO alert (tenant_id, device_id, kind, severity, message, opened_at, resolved_at)
                          VALUES (%(t)s, %(d)s, 'offline', 'critical', 'zařízení je offline', %(a)s, %(r)s)""",
                       {"t": tid, "d": ap, "a": ago(8), "r": ago(5)})
            ws = restartwin.windows(tx, sid, ago(60), now)
            assert len(ws) == 1 and ws[0]["covered"] == {sw, ap} and ws[0]["parent"] == (gw, "ether2")
        c = _login(app)
        url = f"/api/admin/tenants/{tid}/sites/{sid}/timeline?hours=1&limit=3000&cats=topo,port,alert"
        ev = c.get(url).json()["events"]
        got = sorted((e["cat"], e["kind"], e.get("device"), e.get("port")) for e in ev)
        assert got == [("port", "link", "gw", "ether9"), ("port", "link", "sw-hala", "ether7"),
                       ("topo", "restart", "sw-hala", None)], got
        r = next(e for e in ev if e["kind"] == "restart")
        # 5 port events, the map move and the offline alert of the AP
        assert r["a"] == "upgrade" and r["b"] == "7.20.6" and r["below"] == 1 and r["hidden"] == 7 and r["node"] == "sw-hala"
        # the device filter: the AP's timeline explains its outage by the update of the switch above it
        ev = c.get(url + f"&device={ap}").json()["events"]
        assert [(e["cat"], e["kind"]) for e in ev] == [("topo", "restart")]
        # alerts: an offline device inside the window opens no alert; after the window it does
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'offline' WHERE id = %(d)s", {"d": ap})
            assert restartwin.quiet_devices(tx) == {sw, ap}
        opened, _closed = alerts.reconcile(db)
        assert not [a for a in opened if a["kind"] == "offline"]
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET sent_at = %(a)s", {"a": ago(restartwin.MINUTES["upgrade"] + 1)})
            assert restartwin.quiet_devices(tx) == set()
        opened, _closed = alerts.reconcile(db)
        assert [str(a["device_id"]) for a in opened if a["kind"] == "offline"] == [ap]
        # a reboot nobody ordered from the controller has no window: everything is shown
        with operator_scope(db) as tx:
            tx.execute("UPDATE device_command SET status = 'cancelled'")
        ev = c.get(url).json()["events"]
        assert not [e for e in ev if e["kind"] == "restart"] and len([e for e in ev if e["cat"] == "port"]) == 7
    finally:
        drop_db(name)
