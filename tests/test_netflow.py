"""Traffic by clients: NetFlow v5 / v9 / IPFIX parsing, client detection, sums, writing, API and the gateway script."""
import ipaddress
import struct

import pytest

from mtcontroller import flow


def ip4(a):
    return ipaddress.ip_address(a).packed


# template 256: src4, dst4, sport, dport, proto, bytes, pkts, destination address after NAT, unknown field (skip)
FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4), (226, 4), (21, 4)]


def record(src, dst, sport, dport, proto, nbytes, pkts, nat_dst="0.0.0.0"):
    return ip4(src) + ip4(dst) + struct.pack("!HHBII", sport, dport, proto, nbytes, pkts) + ip4(nat_dst) + b"\0\0\0\0"


def v9(records, template=True, source_id=7):
    sets = b""
    if template:
        t = struct.pack("!HH", 256, len(FIELDS)) + b"".join(struct.pack("!HH", *f) for f in FIELDS)
        sets += struct.pack("!HH", 0, 4 + len(t)) + t
        # options template (exporter statistics) – its data must not be read as flows
        opt = struct.pack("!HHH", 257, 4, 4) + struct.pack("!HH", 1, 4) + struct.pack("!HH", 41, 4)
        sets += struct.pack("!HH", 1, 4 + len(opt)) + opt
        sets += struct.pack("!HH", 257, 4 + 8) + b"\0" * 8
    if records:
        body = b"".join(records)
        pad = (-len(body)) % 4
        sets += struct.pack("!HH", 256, 4 + len(body) + pad) + body + b"\0" * pad
    return struct.pack("!HHIIII", 9, len(records) + 1, 1000, 1700000000, 1, source_id) + sets


def ipfix(records):
    t = struct.pack("!HH", 256, len(FIELDS) + 1) + b"".join(struct.pack("!HH", *f) for f in FIELDS)
    t += struct.pack("!HHI", 0x8000 | 99, 0xFFFF, 14988)         # vendor field with variable length
    sets = struct.pack("!HH", 2, 4 + len(t)) + t
    body = b"".join(r + b"\x03abc" for r in records)
    sets += struct.pack("!HH", 256, 4 + len(body)) + body
    return struct.pack("!HHIII", 10, 16 + len(sets), 1700000000, 1, 5) + sets


UP = record("192.168.88.10", "142.250.1.1", 50000, 443, 6, 1500, 10)
DOWN = record("142.250.1.1", "193.165.120.202", 443, 50000, 6, 90000, 70, "192.168.88.10")


def test_parser_v9_ipfix_v5():
    p = flow.Parser()
    assert p.parse(v9([UP], template=False), "10.200.1.1") == []          # data before the template are dropped
    recs = p.parse(v9([UP, DOWN]), "10.200.1.1")
    assert len(recs) == 2 and recs[0] == {"src": "192.168.88.10", "dst": "142.250.1.1", "sport": 50000, "dport": 443,
                                          "proto": 6, "bytes": 1500, "pkts": 10, "nat_dst": "0.0.0.0"}
    assert recs[1]["nat_dst"] == "192.168.88.10"
    assert len(p.parse(v9([UP], template=False), "10.200.1.1")) == 1      # the template remembers the source…
    assert p.parse(v9([UP], template=False), "10.200.1.9") == []          # …and does not belong to another source
    assert p.parse(v9([UP], template=False, source_id=8), "10.200.1.1") == []
    r = flow.Parser().parse(ipfix([UP, DOWN]), "10.200.1.1")
    assert [x["bytes"] for x in r] == [1500, 90000] and r[0]["dport"] == 443
    v5 = struct.pack("!HHIIIIBBH", 5, 1, 0, 0, 0, 0, 0, 0, 0) + ip4("192.168.1.5") + ip4("8.8.8.8") + ip4("0.0.0.0") \
        + struct.pack("!HHIIIIHHBBBBHHBBH", 1, 2, 3, 400, 0, 0, 1234, 53, 0, 0, 17, 0, 0, 0, 0, 0, 0)
    assert flow.Parser().parse(v5, "x") == [{"src": "192.168.1.5", "dst": "8.8.8.8", "sport": 1234, "dport": 53,
                                             "proto": 17, "bytes": 400, "pkts": 3}]
    for junk in (b"", b"\x00\x09", b"\x00\x09" + b"\xff" * 40, b"\x00\x0a" + b"\x00" * 30, bytes(range(256))):
        assert flow.Parser().parse(junk, "x") == []                       # nonsense breaks nothing


def test_classify_and_names():
    c = flow.classify
    assert c({"src": "192.168.88.10", "dst": "1.1.1.1", "sport": 5, "dport": 443, "proto": 6, "bytes": 10}) == \
        ("192.168.88.10", "1.1.1.1", 6, 443, 10, 0)
    # inbound: the destination is the gateway's public address, the client is in the post-NAT address
    assert c({"src": "1.1.1.1", "dst": "193.165.120.202", "nat_dst": "192.168.88.10", "sport": 443, "dport": 5,
              "proto": 6, "bytes": 99}) == ("192.168.88.10", "1.1.1.1", 6, 443, 0, 99)
    assert c({"src": "1.1.1.1", "dst": "10.0.0.5", "nat_dst": "0.0.0.0", "sport": 53, "dport": 7, "proto": 17,
              "bytes": 9}) == ("10.0.0.5", "1.1.1.1", 17, 53, 0, 9)
    assert c({"src": "1.1.1.1", "dst": "8.8.8.8", "proto": 1, "sport": 7, "dport": 8, "bytes": 4}) == \
        ("1.1.1.1", "8.8.8.8", 1, 0, 4, 0)                                # ICMP has no ports
    # between internal addresses: the server's reply belongs to the client that asked (not to the server as a new port)
    assert c({"src": "192.168.1.231", "dst": "172.20.2.26", "sport": 445, "dport": 56798, "proto": 6, "bytes": 700}) == \
        ("172.20.2.26", "192.168.1.231", 6, 445, 0, 700)
    assert c({"src": "192.168.1.231", "dst": "172.20.2.26", "sport": 2222, "dport": 40000, "proto": 6, "bytes": 7}) == \
        ("172.20.2.26", "192.168.1.231", 6, 2222, 0, 7)
    assert c({"src": "172.20.2.26", "dst": "192.168.1.231", "sport": 56798, "dport": 445, "proto": 6, "bytes": 50}) == \
        ("172.20.2.26", "192.168.1.231", 6, 445, 50, 0)
    assert c({"src": "10.0.0.1", "dst": "10.0.0.2", "sport": 123, "dport": 123, "proto": 17, "bytes": 5})[3:] == (123, 5, 0)
    assert c({"src": "10.0.0.1", "dst": "10.0.0.2", "sport": 50000, "dport": 60000, "proto": 17, "bytes": 5})[0] == "10.0.0.1"
    assert c({"src": "1.1.1.1"}) is None
    assert flow.service_name(6, 443) == "HTTPS" and flow.service_name(17, 40000) == "UDP/40000"
    assert flow.service_name(1, 0) == "ICMP" and flow.service_name(0, 0) == "ostatní"


def test_gateway_script():
    from test_routeros import OPTS, _balanced

    from mtcontroller import routeros

    on = flow.config_body(True, "10.200.0.1", 2055, "10.200.1.2")
    assert "/ip traffic-flow target remove [find dst-address=10.200.0.1 port=2055]" in on
    assert "target add dst-address=10.200.0.1 port=2055 version=9 src-address=10.200.1.2" in on and "enabled=yes" in on
    off = flow.config_body(False, "10.200.0.1", 2055, None)
    assert "target add" not in off and "[:len [/ip traffic-flow target find]] = 0" in off and "enabled=no" in off
    for body in (on, off):
        s = routeros.wrap_command("https://c.example/api/checkin/ack?id=13", "KEY", body, OPTS)
        assert _balanced(s), s
        s.encode("ascii")
        assert "mtc" in s
    with pytest.raises(ValueError):
        flow.config_body(True, '10.0.0.1"; /system reset', 2055, None)


def test_collector_and_api():
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        url = base + f"/sites/{sid}/traffic"
        r = c.get(url).json()
        assert r["gateways"] == [] and r["total"]["up"] == 0 and r["clients"] == []
        assert c.post(base + f"/devices/{sw}/flow", json_body={"enabled": True}).status_code == 400   # gateway only
        assert c.post(base + f"/devices/{gw}/flow", json_body={"enabled": "ano"}).status_code == 400
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": gw})
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, hostname, ip, device_id, device, port)
                          VALUES (%(t)s, %(s)s, '50:00:00:00:00:01', 'pc-vera', '192.168.88.10', %(g)s, 'gw', 'ether5')""",
                       {"t": tid, "s": sid, "g": gw})
        col = flow.Collector(db, settings)
        col.refresh(force=True)
        assert col.receive(v9([UP]), "10.200.1.1") == 0                    # collection off → source unknown
        r = c.post(base + f"/devices/{gw}/flow", json_body={"enabled": True})
        assert r.status_code == 200 and r.json()["enabled"] is True, r.text
        with operator_scope(db) as tx:
            cmd = tx.fetchone("SELECT kind, params, status FROM device_command WHERE device_id = %(d)s AND kind = 'flow'",
                              {"d": gw})
            aud = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'device.flow'")["n"]
        assert cmd["params"] == {"enabled": True} and aud == 1
        col.refresh(force=True)
        assert col.receive(v9([UP]), "10.9.9.9") == 0                      # foreign address
        now = 1_700_000_000.0
        other = record("192.168.88.11", "8.8.8.8", 40000, 53, 17, 200, 2)
        assert col.receive(v9([UP, DOWN, UP, other]), "10.200.1.1", now) == 4
        settings.flow.max_rows_per_hour = 20
        assert col.flush() == 2 and col.flush() == 0
        with operator_scope(db) as tx:
            tx.execute("UPDATE flow_hourly SET hour = date_trunc('hour', now())")
        with operator_scope(db) as tx:
            # five-minute buckets: two clients in one; move into the just closed five-minute bucket
            five = tx.fetchall("SELECT host(client) AS c, bytes_up, bytes_down, flows FROM flow_5min ORDER BY client")
            tx.execute("UPDATE flow_5min SET at = date_bin('5 minutes', now(), 'epoch') - interval '10 minutes'")
        assert [(x["c"], x["bytes_up"], x["bytes_down"], x["flows"]) for x in five] == [("192.168.88.10", 3000, 90000, 3), ("192.168.88.11", 200, 0, 1)]
        r = c.get(url + "?hours=24").json()
        assert r["step"] == 300 and len(r["series"]) == 1 and (r["series"][0]["up"], r["series"][0]["down"]) == (3200, 90000)
        assert r["gateways"][0]["flows_per_s"] == round(4 / 300, 1)
        assert c.get(url + "?hours=720").json()["step"] == 3600                # a longer window comes from hourly sums
        # slice: clients exactly from the five-minute buckets; a slice outside the data is empty
        from datetime import datetime, timedelta, timezone
        t0 = datetime.now(timezone.utc)
        iso = lambda t: t.isoformat().replace("+00:00", "Z")
        seg = c.get(url + f"?hours=24&from={iso(t0 - timedelta(minutes=20))}&to={iso(t0)}").json()
        assert seg["total"]["up"] == 3200 and [x["ip"] for x in seg["clients"]] == ["192.168.88.10", "192.168.88.11"]
        assert len(seg["series"]) == 1                                         # the series stays for the whole window
        empty = c.get(url + f"?hours=24&from={iso(t0 - timedelta(hours=5))}&to={iso(t0 - timedelta(hours=4))}").json()
        assert empty["total"]["up"] == 0 and empty["clients"] == []
        assert c.get(url + "?hours=24&from=nesmysl").status_code == 400
        # group: only the traffic of its clients
        from mtcontroller import groups as grp
        g = grp.create(db, tid, "Kancelář", members=[{"kind": "client", "ref": "50:00:00:00:00:01"}])
        only = c.get(url + f"?hours=24&group={g['id']}").json()
        assert only["total"]["up"] == 3000 and [x["ip"] for x in only["clients"]] == ["192.168.88.10"]
        none = grp.create(db, tid, "Prázdná")
        assert c.get(url + f"?hours=24&group={none['id']}").json()["total"]["flows"] == 0
        r = c.get(url + "?hours=24").json()
        assert r["gateways"][0]["id"] == gw and r["gateways"][0]["enabled"] is True and r["gateways"][0]["last_hour"]
        assert r["total"] == {"up": 3200, "down": 90000, "flows": 4, "clients": 2}
        top = r["clients"][0]
        assert top["ip"] == "192.168.88.10" and top["hostname"] == "pc-vera" and top["mac"] == "50:00:00:00:00:01"
        assert top["up"] == 3000 and top["down"] == 90000 and r["clients"][1]["hostname"] is None
        assert r["peers"][0]["ip"] == "142.250.1.1" and r["peers"][0]["service"] == "HTTPS"
        assert [s["name"] for s in r["services"]] == ["HTTPS", "DNS"] and len(r["series"]) == 1
        one = c.get(url + "?client=192.168.88.11").json()
        assert one["total"]["up"] == 200 and [p["ip"] for p in one["peers"]] == ["8.8.8.8"]
        assert c.get(url + "?client=nesmysl").status_code == 400

        # row limit: the rest is summed into "other"; the same for cleaning closed hours
        many = [record("192.168.88.10", f"9.9.{i // 200}.{i % 200 + 1}", 40000, 443, 6, 100 + i, 1) for i in range(30)]
        for i in range(0, 30, 10):
            col.receive(v9(many[i:i + 10]), "10.200.1.1", now + 7200)
        assert col.flush() == 21                                           # the 20 largest + other
        with operator_scope(db) as tx:
            o = tx.fetchone("""SELECT bytes_up, flows FROM flow_hourly WHERE peer = '0.0.0.0'::inet AND port = 0""")
            assert o["flows"] == 10 and o["bytes_up"] == sum(100 + i for i in range(10))
            tx.execute("UPDATE flow_hourly SET hour = date_trunc('hour', now()) - interval '1 hour' WHERE peer <<= '9.9.0.0/16'::inet OR port = 0")
        assert flow.compact(db, 5) == 15
        with operator_scope(db) as tx:
            n = tx.fetchone("""SELECT count(*) AS n, sum(bytes_up) AS b FROM flow_hourly
                               WHERE hour = date_trunc('hour', now()) - interval '1 hour'""")
        assert n["n"] == 6 and n["b"] == sum(100 + i for i in range(30))   # nothing got lost
        # networks with a special mode: "do not track" drops the flow, "do not store destinations" keeps only volume and service
        col.flush()
        with operator_scope(db) as tx:
            tx.execute("UPDATE site SET flow_conf = %(c)s", {"c": {"nets": [{"cidr": "192.168.88.0/24", "mode": "off"}]}})
        col.refresh(force=True)
        assert col.receive(v9([UP]), "10.200.1.1", now - 120) == 0 and col.agg == {}
        with operator_scope(db) as tx:
            tx.execute("UPDATE site SET flow_conf = %(c)s", {"c": {"nets": [{"cidr": "192.168.88.0/24", "mode": "no_peers"}]}})
        col.refresh(force=True)
        assert col.receive(v9([UP]), "10.200.1.1", now - 120) == 1
        assert [(k[3], k[5]) for k in col.agg] == [("0.0.0.0", 443)]
        col.agg, col.agg5 = {}, {}
        with operator_scope(db) as tx:
            tx.execute("UPDATE site SET flow_conf = '{}'")
        col.refresh(force=True)
        # safeguard against flooding and disabling
        settings.flow.max_packets_per_minute = 2
        assert [col.receive(v9([UP]), "10.200.1.1", now) for _ in range(3)] == [1, 1, 0] and col.dropped == 1
        assert c.post(base + f"/devices/{gw}/flow", json_body={"enabled": False}).json()["enabled"] is False
        col.refresh(force=True)
        assert col.receive(v9([UP]), "10.200.1.1", now + 600) == 0
        with operator_scope(db) as tx:
            tx.execute("UPDATE flow_hourly SET hour = now() - interval '40 days'")
        assert flow.retention(db, 30) > 0
    finally:
        drop_db(name)


def test_access_log_redacts_tokens():
    import logging

    from mtcontroller.web.app import RedactTokens, redact_path

    assert redact_path("/adopt/AbC-123_x/register") == "/adopt/***/register"
    assert redact_path("/enroll/KEY?role=ap") == "/enroll/***?role=ap"
    assert redact_path("/enroll/KEY/default/switch") == "/enroll/***/default/switch"
    assert redact_path("/api/checkin") == "/api/checkin" and redact_path("/api/admin/x/adopt/y") == "/api/admin/x/adopt/y"
    rec = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                            ("1.2.3.4:5", "GET", "/enroll/tajny-klic?role=ap", "1.1", 200), None)
    assert RedactTokens().filter(rec) and "tajny-klic" not in rec.getMessage() and "/enroll/***?role=ap" in rec.getMessage()


def test_collector_memory_cap(monkeypatch):
    class S:
        class flow:
            max_packets_per_minute = 10**9
    col = flow.Collector.__new__(flow.Collector)
    col.parser, col.devices, col.agg, col.dropped, col.settings = flow.Parser(), {"10.0.0.1": {"id": "d", "tenant": "t", "site": "s"}}, {}, 0, S
    from collections import defaultdict
    col.rate, col.agg5 = defaultdict(lambda: [0, 0]), {}
    monkeypatch.setattr(flow, "MAX_KEYS", 3)
    recs = [record(f"192.168.{i}.1", "1.1.1.1", 1000, 443, 6, 100, 1) for i in range(40)]
    assert col.receive(v9(recs), "10.0.0.1", 1_700_000_000.0) == 40
    assert len(col.agg) == 4                                              # 3 keys + a single "other" per gateway
    assert sum(v[0] for v in col.agg.values()) == 4000                    # nothing got lost
    assert len(col.agg5) == 4 and sum(v[0] for v in col.agg5.values()) == 4000    # the same for five-minute buckets
    rows = flow._five_rows({("d", 1, f"10.0.0.{i}"): [i, 0, 1] for i in range(1, 6)}, limit=2)
    assert rows == {("d", 1, "10.0.0.5"): [5, 0, 1], ("d", 1, "10.0.0.4"): [4, 0, 1], ("d", 1, "0.0.0.0"): [6, 0, 3]}


def test_names_from_dns_cache():
    rows = [{"name": "www.firma.cz.", "type": "CNAME", "data": "firma.cdn.example.net."},
            {"name": "firma.cdn.example.net", "type": "CNAME", "data": "e1234.akamaiedge.net"},
            {"name": "e1234.akamaiedge.net", "type": "A", "data": "23.1.2.3"},
            {"name": "Seznam.cz", "type": "A", "data": "77.75.77.222"},
            {"name": "ipv6.example.org", "type": "AAAA", "data": "2001:DB8::1"},
            {"name": "divne", "type": "A", "data": "neni-adresa"}, {"name": "txt.example", "type": "TXT", "data": "x"},
            {"name": "a.loop", "type": "CNAME", "data": "b.loop"}, {"name": "b.loop", "type": "CNAME", "data": "a.loop"},
            {"name": "a.loop", "type": "A", "data": "10.0.0.1"}, "smetí", {"type": "A"}]
    got = flow.names_from_cache(rows)
    assert got["23.1.2.3"] == "www.firma.cz" and got["77.75.77.222"] == "seznam.cz" and got["2001:db8::1"] == "ipv6.example.org"
    assert got["10.0.0.1"] in ("a.loop", "b.loop") and len(got) == 4
    assert flow.names_from_cache(None) == {} and flow.names_from_cache({"x": 1}) == {}
    assert flow.registrable("a.b.googlevideo.com") == "googlevideo.com" and flow.registrable("www.bbc.co.uk") == "bbc.co.uk"
    assert flow.registrable("seznam.cz") == "seznam.cz" and flow.registrable("localhost") == "localhost"


def test_client_conversations_names_and_baseline():
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller.db import operator_scope, tenant_scope
    from mtcontroller.worker import __main__ as worker

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        with tenant_scope(db, tid) as tx:
            tx.execute("UPDATE device SET role = 'gateway', flow_enabled = true WHERE id = %(d)s", {"d": gw})
            tx.execute("""INSERT INTO client (tenant_id, site_id, mac, hostname, ip, device_id, device, port)
                          VALUES (%(t)s, %(s)s, '50:00:00:00:00:02', 'nvr-01', '192.168.30.2', %(g)s, 'gw', 'ether2')""",
                       {"t": tid, "s": sid, "g": gw})
            ins = lambda ago, peer, port, up, down: tx.execute(
                """INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up, bytes_down, flows)
                   VALUES (%(t)s, %(s)s, %(d)s, date_trunc('hour', now()) - make_interval(hours => %(a)s::int), '192.168.30.17',
                           %(p)s::inet, 6, %(port)s, %(u)s, %(dn)s, 1)""",
                {"t": tid, "s": sid, "d": gw, "a": ago, "p": peer, "port": port, "u": up, "dn": down})
            ins(1, "47.91.72.14", 443, 4_000_000, 10_000)          # today: a new destination, a lot sent
            ins(2, "192.168.30.2", 554, 200_000, 2_000)
            for day in (2, 3, 4):                                  # usual days: only the NVR
                ins(24 * day, "192.168.30.2", 554, 300_000, 3_000)

        class Api:
            def request(self, method, path, body=None, params=None):
                assert (method, path) == ("GET", "/ip/dns/cache/all")
                return [{"name": "upload.example-cloud.cn", "type": "A", "data": "47.91.72.14"}]

        import mtcontroller.services as services
        orig = services.device_api
        services.device_api = lambda tx, box, d: Api()
        try:
            assert worker.poll_dns_names(db, box) == 1 and worker.poll_dns_names(db, box) == 0      # the second time only after the interval
        finally:
            services.device_api = orig
        c = _login(app)
        r = c.get(f"/api/admin/tenants/{tid}/sites/{sid}/traffic?hours=24&client=192.168.30.17").json()
        conv = r["conversations"]
        assert [(x["ip"], x["service"], x["up"], x["fresh"]) for x in conv] == [("47.91.72.14", "HTTPS", 4_000_000, True),
                                                                                  ("192.168.30.2", "RTSP", 200_000, False)]
        assert (conv[0]["name"], conv[0]["domain"], conv[1]["local"]) == ("upload.example-cloud.cn", "example-cloud.cn", "nvr-01")
        assert r["names"] is True and r["peers"][0]["domain"] == "example-cloud.cn"
        b = r["baseline"]
        assert (b["days"], b["day_up"], b["last24_up"], b["new_peers"]) == (3, 300_000, 4_200_000, 1)
        assert c.get(f"/api/admin/tenants/{tid}/sites/{sid}/traffic?hours=24").json()["conversations"] == []
        with operator_scope(db) as tx:
            assert flow.site_traffic(tx, sid, 24, "192.168.30.17", names=False)["conversations"][0]["name"] is None   # without permission no names
    finally:
        drop_db(name)
