"""Přehled lokality (maketa 39): zdraví po rolích, řízená/sledovaná, rozložení signálu, služby z NetFlow."""
from helpers import drop_db
from test_modules import _adopted, _env

from mtcontroller import dash, inventory
from mtcontroller.db import operator_scope, tenant_scope


def test_site_dash_health_signal_services():
    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "G1", "10.200.1.1", "gw")
        ap = _adopted(db, box, tid, sid, "A1", "10.200.1.2", "ap")
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway', managed_at = now() WHERE id = %(d)s", {"d": gw})
            tx.execute("UPDATE device SET role = 'ap', state = 'offline' WHERE id = %(d)s", {"d": ap})
            for i, (ssid, sig) in enumerate([(None, None), ("Firma", "-45"), ("Firma", "-58@5Ghz"), ("Firma", "-80"), ("Firma", "-81")]):
                tx.execute("""INSERT INTO client (tenant_id, site_id, mac, device_id, device, ssid, signal, last_seen)
                              VALUES (%(t)s, %(s)s, %(m)s, %(d)s, 'ap', %(ssid)s, %(sig)s, now())""",
                           {"t": tid, "s": sid, "m": f"02:00:00:00:00:0{i}", "d": ap, "ssid": ssid, "sig": sig})
            for proto, port, b in [(6, 443, 900), (17, 443, 300), (6, 445, 100), (6, 22, 50), (17, 53, 40), (6, 25, 30), (0, 0, 7)]:
                tx.execute("""INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up, bytes_down, flows)
                              VALUES (%(t)s, %(s)s, %(d)s, date_trunc('hour', now()), '10.0.0.5', '1.1.1.1', %(p)s, %(o)s, %(b)s, 0, 1)""",
                           {"t": tid, "s": sid, "d": gw, "p": proto, "o": port, "b": b})
        inventory.store(db, tid, gw, {"resource": {"cpu-load": "12", "uptime": "9d"}}, [])
        with tenant_scope(db, tid) as tx:
            d = dash.site_dash(tx, sid, 24)
        c = d["counts"]
        assert (c["managed"], c["watched"], c["foreign"], c["wired"], c["wifi"]) == (1, 1, 0, 1, 4)
        assert d["roles"]["ap"]["total"] == 1 and d["roles"]["ap"]["offline"][0]["id"] == ap
        assert d["roles"]["gateway"]["offline"] == [] and d["gateway"]["cpu"] == 12
        assert [b["clients"] for b in d["signal_hist"]] == [1, 1, 0, 0, 2]
        svc = d["services"]
        assert [s["name"] for s in svc] == ["HTTPS", "QUIC", "SMB", "SSH", ""]
        assert svc[-1]["bytes"] == 40 + 30 + 7          # zbytek + řádek „ostatní“ z toků
    finally:
        drop_db(name)
