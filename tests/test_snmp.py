"""SNMP client: encoding against a known packet, type decoding, robustness against broken responses
and reading against an imitated agent over real UDP (v1 and v2c)."""

import random
import socket
import threading

import pytest

from mtcontroller import snmp
from mtcontroller.snmp import _int, _oid, _read, _tlv


def _u(tag, n):
    return _tlv(tag, n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big"))


WALK = {  # like a NanoStation 5AC loco (airOS 8.7, SNMP v1 only) – values from its walk
    "1.3.6.1.2.1.1.1.0": _tlv(0x04, b"Linux 2.6.32.68 #1 Fri Feb 27 20:06:59 Europe 2026 mips"),
    "1.3.6.1.2.1.1.2.0": _oid("1.3.6.1.4.1.10002.1"),
    "1.3.6.1.2.1.1.3.0": _u(0x43, 332696200),
    "1.3.6.1.2.1.1.5.0": _tlv(0x04, b"Statek-CL"),
    "1.3.6.1.2.1.1.6.0": _tlv(0x04, b"Kravin AP"),
    "1.3.6.1.2.1.2.2.1.2.2": _tlv(0x04, b"eth0"), "1.3.6.1.2.1.2.2.1.2.7": _tlv(0x04, b"ath0"),
    "1.3.6.1.2.1.2.2.1.5.2": _u(0x42, 1000000000), "1.3.6.1.2.1.2.2.1.5.7": _u(0x42, 0),
    "1.3.6.1.2.1.2.2.1.6.2": _tlv(0x04, bytes.fromhex("68D79ABF0CE0")), "1.3.6.1.2.1.2.2.1.6.7": _tlv(0x04, bytes.fromhex("68D79ABE0CE0")),
    "1.3.6.1.2.1.2.2.1.7.2": _int(1), "1.3.6.1.2.1.2.2.1.7.7": _int(1),
    "1.3.6.1.2.1.2.2.1.8.2": _int(1), "1.3.6.1.2.1.2.2.1.8.7": _int(2),
    "1.3.6.1.2.1.2.2.1.10.2": _u(0x41, 3496240886), "1.3.6.1.2.1.2.2.1.10.7": _u(0x41, 2530688458),
    "1.3.6.1.2.1.2.2.1.14.2": _u(0x41, 0), "1.3.6.1.2.1.2.2.1.14.7": _u(0x41, 0),
    "1.3.6.1.2.1.2.2.1.16.2": _u(0x41, 1922120602), "1.3.6.1.2.1.2.2.1.16.7": _u(0x41, 673626317),
    "1.3.6.1.2.1.2.2.1.20.2": _u(0x41, 0), "1.3.6.1.2.1.2.2.1.20.7": _u(0x41, 60),
    "1.3.6.1.4.1.10002.1.1.1.1.2.0": _u(0x42, 13356),
    "1.3.6.1.4.1.41112.1.4.1.1.4.1": _int(5180),
    "1.3.6.1.4.1.41112.1.4.5.1.8.1": _int(-96),
    "1.3.6.1.4.1.41112.1.4.9.5.0": _tlv(0x04, b"0.00"),
}


class Agent:
    """Imitation of an SNMP agent: GET, GETNEXT, GETBULK over a fixed table. A wrong community is silently dropped."""

    def __init__(self, table=None, community=b"public", versions=(0, 1)):
        self.table = dict(table or WALK)
        self.community, self.versions, self.requests = community, versions, 0
        # a misbehaving device: drops every Nth query, sends junk before the reply, cannot handle more values in a query,
        # does not answer some branches at all
        self.drop_every, self.garbage, self.max_binds, self.silent = 0, False, 0, ()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def close(self):
        self.stop.set()

    def _sorted(self):
        return sorted(self.table, key=lambda o: tuple(int(x) for x in o.split(".")))

    def _next(self, oid):
        k = tuple(int(x) for x in oid.split("."))
        return next((o for o in self._sorted() if tuple(int(x) for x in o.split(".")) > k), None)

    def _run(self):
        while not self.stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.requests += 1
            _, msg, _ = _read(data, 0)
            _, ver, pos = _read(msg, 0)
            _, comm, pos = _read(msg, pos)
            tag, pdu, _ = _read(msg, pos)
            if comm != self.community or ver[0] not in self.versions:
                continue
            _, rid, pos = _read(pdu, 0)
            _, a, pos = _read(pdu, pos)
            _, b, pos = _read(pdu, pos)
            _, binds, _ = _read(pdu, pos)
            oids, p = [], 0
            while p < len(binds):
                _, vb, p = _read(binds, p)
                _, ob, _ = _read(vb, 0)
                oids.append(snmp._dec_oid(ob))
            if self.drop_every and self.requests % self.drop_every == 1:
                continue
            if any(o.startswith(p) for p in self.silent for o in oids):
                continue
            if self.garbage:
                self.sock.sendto(b"\x30\x03abc", peer)
            v1, err, idx, out = ver[0] == 0, 0, 0, []
            if tag == snmp.GET:
                for i, o in enumerate(oids, 1):
                    if o in self.table:
                        out.append(_oid(o) + self.table[o])
                    elif v1:
                        err, idx, out = 2, i, [_oid(x) + b"\x05\x00" for x in oids]
                        break
                    else:
                        out.append(_oid(o) + b"\x81\x00")
            else:
                reps = 1 if tag == snmp.GETNEXT else max(1, int.from_bytes(b, "big"))
                curs = list(oids)
                for _ in range(reps):
                    for i, cur in enumerate(curs):
                        nxt = self._next(cur)
                        if nxt is None and v1:
                            err, idx, out = 2, i + 1, [_oid(x) + b"\x05\x00" for x in oids]
                            break
                        if nxt is None:
                            out.append(_oid(cur) + b"\x82\x00")
                            continue
                        out.append(_oid(nxt) + self.table[nxt])
                        curs[i] = nxt
                    if err:
                        break
            if self.max_binds and len(oids) > self.max_binds:
                err, idx, out = 1, 0, [_oid(x) + b"\x05\x00" for x in oids]
            body = _tlv(0x02, rid) + _int(err) + _int(idx) + _tlv(0x30, b"".join(_tlv(0x30, x) for x in out))
            self.sock.sendto(_tlv(0x30, _tlv(0x02, ver) + _tlv(0x04, comm) + _tlv(snmp.RESPONSE, body)), peer)


def test_encoding_matches_reference_packet():
    # textbook GET sysDescr.0, SNMP v1, community public, request-id 1
    ref = "302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500"
    assert snmp.encode_request(1, "public", snmp.GET, 1, ["1.3.6.1.2.1.1.1.0"]).hex() == ref
    bulk = snmp.encode_request(2, "public", snmp.GETBULK, 1, [".1.3.6.1.2.1.2.2.1.2"], 0, 20).hex()
    # verze 1 (= v2c), PDU a5, non-repeaters 0, max-repetitions 20 (0x14)
    assert bulk == "302702010104067075626c6963a51a02010102010002011430" + "0f300d06092b0601020102020102" + "0500"
    assert _oid("1.3.6.1.4.1.41112.1.4.5.1.5.1").hex() == "060e2b0601040182c118010405010501"      # 41112 = 82 c1 18
    assert snmp.clean_oid(" .1.3.6.1.2.1 ") == "1.3.6.1.2.1"
    for bad in ("", "1", "x.1", "1.3.6.1.-1", "3.1.2", "1.3..6"):
        with pytest.raises(snmp.SnmpError):
            snmp.clean_oid(bad)


def test_decode_types_and_broken_input():
    binds = [("1.3.6.1.2.1.1.3.0", _u(0x43, 332696200), 332696200), ("1.3.6.1.2.1.2.2.1.10.2", _u(0x41, 3496240886), 3496240886),
             ("1.3.6.1.2.1.31.1.1.1.6.2", _u(0x46, 377329143592), 377329143592), ("1.3.6.1.4.1.41112.1.4.5.1.8.1", _int(-96), -96),
             ("1.3.6.1.2.1.1.2.0", _oid("1.3.6.1.4.1.10002.1"), "1.3.6.1.4.1.10002.1"), ("1.3.6.1.2.1.4.20.1.1.1", _tlv(0x40, bytes([192, 168, 93, 52])), "192.168.93.52"),
             ("1.3.6.1.2.1.1.5.0", _tlv(0x04, b"Statek-CL"), b"Statek-CL"), ("1.3.6.1.9.9", b"\x81\x00", snmp.MISSING), ("1.3.6.1.9.10", b"\x82\x00", snmp.END)]
    body = _int(77) + _int(0) + _int(0) + _tlv(0x30, b"".join(_tlv(0x30, _oid(o) + v) for o, v, _ in binds))
    pkt = _tlv(0x30, _int(1) + _tlv(0x04, b"public") + _tlv(snmp.RESPONSE, body))
    rid, err, idx, got = snmp.decode_response(pkt)
    assert (rid, err, idx) == (77, 0, 0) and got == [(o, want) for o, _, want in binds]
    assert snmp.text(b"eth0\x00") == "eth0" and snmp.mac(bytes.fromhex("68D79ABF0CE0")) == "68:D7:9A:BF:0C:E0" and snmp.mac(bytes(6)) == ""
    # truncated, overwritten and random data: always SnmpError, never another exception or a loop
    rnd = random.Random(3)
    for n in range(len(pkt)):
        with pytest.raises(snmp.SnmpError):
            snmp.decode_response(pkt[:n])
    for _ in range(3000):
        b = bytearray(pkt)
        for _ in range(rnd.randint(1, 4)):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        try:
            snmp.decode_response(bytes(b))
        except snmp.SnmpError:
            pass
    with pytest.raises(snmp.SnmpError):
        snmp.decode_response(b"\x30\x84\xff\xff\xff\xff")


@pytest.mark.parametrize("version", [1, 2])
def test_client_get_and_walk(version):
    a = Agent()
    try:
        c = snmp.Snmp("127.0.0.1", a.port, "public", version, timeout=1)
        got = c.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.9.9.9.0", "1.3.6.1.4.1.41112.1.4.5.1.8.1", ".1.3.6.1.2.1.1.3.0"])
        assert got == {"1.3.6.1.2.1.1.5.0": b"Statek-CL", "1.3.6.1.4.1.41112.1.4.5.1.8.1": -96, "1.3.6.1.2.1.1.3.0": 332696200}
        names = c.walk("1.3.6.1.2.1.2.2.1.2")
        assert names == [("1.3.6.1.2.1.2.2.1.2.2", b"eth0"), ("1.3.6.1.2.1.2.2.1.2.7", b"ath0")]
        assert c.walk("1.3.6.1.2.1.31.1.1.1.6") == []                    # a table the device does not have
        assert len(c.walk("1.3.6.1.2.1.2.2.1", limit=5)) == 5              # row count cap
        assert c.walk("1.3.6.1.4.1.41112.1.4.9") == [("1.3.6.1.4.1.41112.1.4.9.5.0", b"0.00")]   # konec stromu
        c.close()
    finally:
        a.close()


def test_client_timeout_and_version_refusal():
    a = Agent(versions=(0,))                                               # like airOS: v1 only
    try:
        c = snmp.Snmp("127.0.0.1", a.port, "spatna", 1, timeout=0.3, retries=1)
        with pytest.raises(snmp.Timeout):
            c.get(["1.3.6.1.2.1.1.5.0"])
        assert c.requests == 2                                             # one extra attempt, not infinitely
        c2 = snmp.Snmp("127.0.0.1", a.port, "public", 2, timeout=0.3, retries=0)
        with pytest.raises(snmp.Timeout):
            c2.get(["1.3.6.1.2.1.1.5.0"])
        assert snmp.Snmp("127.0.0.1", a.port, "public", 1, timeout=1).get(["1.3.6.1.2.1.1.5.0"])
        with pytest.raises(snmp.SnmpError):
            snmp.Snmp("127.0.0.1", a.port, "public", 3)
    finally:
        a.close()


@pytest.mark.parametrize("version", [1, 2])
def test_table_reads_many_columns_per_request(version):
    """Table by rows: several columns in one query; a column the device does not have does not matter."""
    a = Agent()
    try:
        c = snmp.Snmp("127.0.0.1", a.port, "public", version, timeout=1)
        cols = {"descr": "1.3.6.1.2.1.2.2.1.2", "speed": "1.3.6.1.2.1.2.2.1.5", "oper": "1.3.6.1.2.1.2.2.1.8", "in": "1.3.6.1.2.1.2.2.1.10",
                "nic": "1.3.6.1.2.1.2.2.1.99", "out_err": "1.3.6.1.2.1.2.2.1.20", "hc": "1.3.6.1.2.1.31.1.1.1.6"}
        t = c.table(cols)
        assert t == {"2": {"descr": b"eth0", "speed": 1000000000, "oper": 1, "in": 3496240886, "out_err": 0},
                     "7": {"descr": b"ath0", "speed": 0, "oper": 2, "in": 2530688458, "out_err": 60}}
        assert c.requests <= 8, c.requests                 # previously column by column: over twenty queries
        assert c.table({"x": "1.3.6.1.2.1.77.1"}) == {} and list(c.table(cols, limit=1)) == ["2"]
        c.close()
    finally:
        a.close()


def test_client_survives_lossy_and_limited_agent():
    """Dropped queries, junk before the reply and a device that cannot handle a wide query: the result is the same as when calm."""
    cols = {"descr": "1.3.6.1.2.1.2.2.1.2", "speed": "1.3.6.1.2.1.2.2.1.5", "oper": "1.3.6.1.2.1.2.2.1.8", "in": "1.3.6.1.2.1.2.2.1.10"}
    for ver, versions in ((1, (0,)), (2, (0, 1))):
        a = Agent(versions=versions)
        try:
            c = snmp.Snmp("127.0.0.1", a.port, "public", ver, timeout=0.2, retries=3)
            want = c.table(cols)
            sysv = c.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])
            assert want and len(sysv) == 3 and c.lost == 0
            c.close()
            a.drop_every, a.garbage = 3, True
            c = snmp.Snmp("127.0.0.1", a.port, "public", ver, timeout=0.2, retries=3)
            assert c.table(cols) == want and c.get(list(sysv)) == sysv and c.lost > 0
            c.close()
            a.drop_every, a.garbage, a.max_binds = 0, False, 1
            c = snmp.Snmp("127.0.0.1", a.port, "public", ver, timeout=0.2, retries=3)
            assert c.table(cols) == want and c.get(list(sysv)) == sysv
            c.close()
        finally:
            a.close()


def test_client_gives_up_within_budget():
    a = Agent()
    try:
        a.silent = ("1.3.6.1.2.1.2",)
        c = snmp.Snmp("127.0.0.1", a.port, "public", 2, timeout=0.1, retries=50, budget=0.6)
        t0 = __import__("time").monotonic()
        with pytest.raises(snmp.Timeout):
            c.table({"descr": "1.3.6.1.2.1.2.2.1.2"})
        assert __import__("time").monotonic() - t0 < 2
        c.close()
    finally:
        a.close()
