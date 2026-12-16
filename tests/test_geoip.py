"""Countries and networks of destinations: reading DB-IP Lite CSV, import, lookup."""
from __future__ import annotations

import gzip

import pytest

from helpers import drop_db
from mtcontroller import flow, geoip
from mtcontroller.db import operator_scope, tenant_scope
from mtcontroller.services import ServiceError
from test_modules import _adopted, _env

COUNTRY = ["1.0.0.0,1.0.0.255,AU", "47.88.0.0,47.91.255.255,cn", "2001:db8::,2001:db8::ffff,CZ", "10.0.0.0,10.255.255.255,ZZ",
           "nesmysl,1.1.1.1,US", "5.5.5.9,5.5.5.1,DE", "krátký", "8.8.8.0,8.8.8.255,USA"]
ASN = ["1.0.0.0,1.0.0.255,13335,\"Cloudflare, Inc.\"", "47.88.0.0,47.91.255.255,45102,Alibaba US Technology Co.", "9.9.9.0,9.9.9.255,0,nic", "x"]


def test_parse_skips_bad_rows():
    assert list(geoip.parse("country", COUNTRY)) == [("1.0.0.0", "1.0.0.255", "AU"), ("47.88.0.0", "47.91.255.255", "CN"),
                                                      ("2001:db8::", "2001:db8::ffff", "CZ")]
    assert list(geoip.parse("asn", ASN)) == [("1.0.0.0", "1.0.0.255", "AS13335 Cloudflare, Inc."),
                                             ("47.88.0.0", "47.91.255.255", "AS45102 Alibaba US Technology Co.")]
    with pytest.raises(ServiceError):
        list(geoip.parse("mesto", []))


def test_import_lookup_and_traffic(tmp_path):
    db, name, settings, box, app, tid, sid = _env()
    try:
        with operator_scope(db) as tx:
            assert geoip.lookup(tx, ["47.91.72.14"]) == {} and geoip.status(tx)["attribution"] is None
        f = tmp_path / "country.csv.gz"
        f.write_bytes(gzip.compress("\n".join(COUNTRY).encode()))
        with geoip.open_text(str(f)) as fh:
            assert geoip.load(db, "country", fh, "country.csv.gz") == 3
        assert geoip.load(db, "asn", ASN, "asn.csv") == 2
        with pytest.raises(ServiceError):
            geoip.load(db, "country", ["smetí"], "x")                      # an unreadable file does not delete old data
        with operator_scope(db) as tx:
            got = geoip.lookup(tx, ["47.91.72.14", "1.0.0.7", "1.0.1.7", "192.168.1.1", "2606:4700::1", "nesmysl"])
            st = geoip.status(tx)
        assert got["47.91.72.14"] == {"cc": "CN", "asn": "AS45102 Alibaba US Technology Co."}
        assert got["1.0.0.7"]["cc"] == "AU" and got["1.0.1.7"] == {"cc": None, "asn": None}      # gap between ranges
        assert "192.168.1.1" not in got and got["2606:4700::1"] == {"cc": None, "asn": None}
        assert st["country"]["rows"] == 3 and st["asn"]["source"] == "asn.csv" and st["attribution"] == "IP Geolocation by DB-IP"
        # writes only by the operator: in a customer scope RLS refuses the insert
        with pytest.raises(Exception):
            with tenant_scope(db, tid) as tx:
                tx.execute("INSERT INTO geo_range (kind, start, stop, value) VALUES ('country', '9.0.0.0', '9.0.0.1', 'XX')")
        gw = _adopted(db, box, tid, sid, "GW1", "10.200.1.1", "gw")
        with tenant_scope(db, tid) as tx:
            tx.execute("""INSERT INTO flow_hourly (tenant_id, site_id, device_id, hour, client, peer, proto, port, bytes_up, bytes_down, flows)
                          VALUES (%(t)s, %(s)s, %(d)s, date_trunc('hour', now()), '192.168.30.17', '47.91.72.14', 6, 443, 5, 6, 1)""",
                       {"t": tid, "s": sid, "d": gw})
            r = flow.site_traffic(tx, sid, 24, "192.168.30.17")
        assert (r["peers"][0]["cc"], r["conversations"][0]["asn"], r["geo"]) == ("CN", "AS45102 Alibaba US Technology Co.", "IP Geolocation by DB-IP")
    finally:
        drop_db(name)
