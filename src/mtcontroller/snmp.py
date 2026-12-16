"""A small SNMP v1 and v2c client – read-only (GET, GETNEXT, GETBULK) over UDP.

Only stdlib: BER encoding is a few dozen lines, so no dependency is added in Debian. SNMPv3 (encryption and user
authentication) is not here; with v1/v2c the community goes over the network unencrypted, so it is used only for
reading and in the management network. All lengths and counts are checked – the response is foreign input.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from typing import Any

MAX_PACKET = 65535
OID_RE = re.compile(r"^[0-2](\.\d{1,10}){1,60}$")
GET, GETNEXT, RESPONSE, GETBULK = 0xA0, 0xA1, 0xA2, 0xA5
MISSING = object()      # noSuchObject / noSuchInstance
END = object()          # endOfMibView
ERRORS = {1: "odpověď by byla příliš velká", 2: "hodnota neexistuje", 3: "špatná hodnota", 4: "jen pro čtení", 5: "obecná chyba"}


class SnmpError(Exception):
    pass


class Timeout(SnmpError):
    pass


def clean_oid(v: Any) -> str:
    s = str(v or "").strip().lstrip(".")
    if not OID_RE.match(s):
        raise SnmpError(f"neplatné OID: {str(v)[:60]!r}")
    return s


# --- BER ------------------------------------------------------------------------------------------------------


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _int(v: int) -> bytes:
    return _tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big", signed=True))


def _oid(oid: str) -> bytes:
    arcs = [int(x) for x in clean_oid(oid).split(".")]
    out = bytearray()
    for n in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def encode_request(version: int, community: str, pdu: int, req_id: int, oids: list[str], non_rep: int = 0,
                   max_rep: int = 0) -> bytes:
    """SNMP message. `version` 1 or 2 (v2c); for GETBULK non-repeaters and max-repetitions go instead of the error fields."""
    binds = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    body = _int(req_id) + _int(non_rep) + _int(max_rep) + _tlv(0x30, binds)
    return _tlv(0x30, _int(0 if version == 1 else 1) + _tlv(0x04, community.encode()) + _tlv(pdu, body))


def _read(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos + 2 > len(buf):
        raise SnmpError("useknutá odpověď")
    tag, n = buf[pos], buf[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or pos + k > len(buf):
            raise SnmpError("neplatná délka v odpovědi")
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if pos + n > len(buf):
        raise SnmpError("useknutá odpověď")
    return tag, buf[pos:pos + n], pos + n


def _dec_oid(b: bytes) -> str:
    if not b:
        raise SnmpError("prázdné OID")
    arcs, n = [], 0
    for x in b:
        n = (n << 7) | (x & 0x7F)
        if n > 0xFFFFFFFFFF:
            raise SnmpError("neplatné OID")
        if not x & 0x80:
            arcs.append(n)
            n = 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


def _value(tag: int, b: bytes) -> Any:
    if tag == 0x02:
        return int.from_bytes(b, "big", signed=True) if b else 0
    if tag in (0x41, 0x42, 0x43, 0x46, 0x47):          # Counter32, Gauge32, TimeTicks, Counter64, UInteger32
        return int.from_bytes(b, "big") if b else 0
    if tag == 0x04 or tag == 0x44:
        return bytes(b)
    if tag == 0x06:
        return _dec_oid(b)
    if tag == 0x40:
        return str(ipaddress.ip_address(b)) if len(b) in (4, 16) else bytes(b)
    if tag in (0x80, 0x81):
        return MISSING
    if tag == 0x82:
        return END
    return None                                          # NULL and unknown types


def decode_response(data: bytes) -> tuple[int, int, int, list[tuple[str, Any]]]:
    """→ (request-id, error-status, error-index, [(oid, hodnota)])."""
    tag, msg, _ = _read(data, 0)
    if tag != 0x30:
        raise SnmpError("odpověď není zpráva SNMP")
    _, _ver, pos = _read(msg, 0)
    _, _comm, pos = _read(msg, pos)
    tag, pdu, _ = _read(msg, pos)
    if tag != RESPONSE:
        raise SnmpError("odpověď není typu Response")
    out, pos = [], 0
    nums = []
    for _ in range(3):
        t, b, pos = _read(pdu, pos)
        if t != 0x02:
            raise SnmpError("neplatná hlavička odpovědi")
        nums.append(int.from_bytes(b, "big", signed=True) if b else 0)
    t, binds, _ = _read(pdu, pos)
    if t != 0x30:
        raise SnmpError("neplatný seznam hodnot")
    pos = 0
    while pos < len(binds):
        t, vb, pos = _read(binds, pos)
        if t != 0x30:
            raise SnmpError("neplatná položka odpovědi")
        t1, ob, p2 = _read(vb, 0)
        t2, val, _ = _read(vb, p2)
        if t1 != 0x06:
            raise SnmpError("položka bez OID")
        out.append((_dec_oid(ob), _value(t2, val)))
        if len(out) > 5000:
            raise SnmpError("příliš mnoho položek v odpovědi")
    return nums[0], nums[1], nums[2], out


# --- helper conversions ------------------------------------------------------------------------------------------


def text(v: Any) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").replace("\x00", "").strip()
    return "" if v is None or v is MISSING or v is END else str(v)


def mac(v: Any) -> str:
    return ":".join(f"{x:02X}" for x in v) if isinstance(v, bytes) and len(v) == 6 and any(v) else ""


def under(oid: str, base: str) -> bool:
    return oid.startswith(base + ".")


def _key(oid: str) -> tuple[int, ...]:
    return tuple(int(x) for x in oid.split("."))


# --- klient ---------------------------------------------------------------------------------------------------


class Snmp:
    """Client for one device. It counts with small devices (SwOS, UPS, radios) answering slowly, sometimes dropping a
    query and not answering a larger query at all or with an error:

    - an unanswered query is repeated with a longer wait (timeout × 1, 1.5, 2…),
    - after the first loss a short pause is inserted between queries (a flooded agent drops batches),
    - a damaged packet is taken as lost, not as an error,
    - a multi-value query the device refuses (response too big, general error) or answers incompletely is split into
      smaller ones – down to one value per query,
    - the whole read has a cap of `budget` seconds so one device does not delay the others.
    `requests` and `lost` say how many queries went out and how many stayed unanswered."""

    def __init__(self, host: str, port: int = 161, community: str = "public", version: int = 2, timeout: float = 2.0,
                 retries: int = 1, budget: float = 60.0) -> None:
        if version not in (1, 2):
            raise SnmpError("podporované je SNMP v1 a v2c")
        self.version, self.community, self.timeout, self.retries = version, community, timeout, retries
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(fam, socket.SOCK_DGRAM)
        self._sock.connect((host, port))                 # connected UDP socket: the kernel drops other senders
        self.requests = self.lost = 0
        self._deadline = time.monotonic() + budget
        self._pause = 0.0

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _ask(self, pdu: int, oids: list[str], non_rep: int = 0, max_rep: int = 0) -> tuple[int, int, list[tuple[str, Any]]]:
        rid = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
        pkt = encode_request(self.version, self.community, pdu, rid, oids, non_rep, max_rep)
        if self._pause:
            time.sleep(self._pause)
        for attempt in range(self.retries + 1):
            left = self._deadline - time.monotonic()
            if left <= 0:
                raise Timeout("čtení přes SNMP trvalo příliš dlouho (zařízení odpovídá pomalu nebo zahazuje dotazy)")
            self.requests += 1
            until = time.monotonic() + min(self.timeout * (1 + attempt / 2), left)
            try:
                self._sock.send(pkt)
                while True:
                    wait = until - time.monotonic()
                    if wait <= 0:
                        break
                    self._sock.settimeout(wait)
                    try:
                        got, err, idx, binds = decode_response(self._sock.recv(MAX_PACKET))
                    except SnmpError:
                        continue                         # damaged packet: keep waiting for the right response
                    if got == rid:                       # older late responses (another request-id) are skipped
                        return err, idx, binds
            except socket.timeout:
                pass
            except OSError as e:
                raise SnmpError(f"zařízení na SNMP neodpovídá ({type(e).__name__})") from None
            self.lost += 1
            self._pause = 0.05
        raise Timeout("zařízení na SNMP neodpovídá (špatná community, verze, nebo filtr)")

    def get(self, oids: list[str]) -> dict[str, Any]:
        """Values for the given OIDs; what the device does not have is missing from the result."""
        out: dict[str, Any] = {}
        todo = [clean_oid(o) for o in oids]
        size = 20
        while todo:
            chunk, todo = todo[:size], todo[size:]
            while chunk:
                err, idx, binds = self._ask(GET, chunk)
                if err == 0 and (len(binds) >= len(chunk) or len(chunk) == 1):
                    out.update({o: v for o, v in binds if v is not MISSING and v is not END})
                    break
                if err == 2 and 1 <= idx <= len(chunk):  # v1: one missing OID breaks the whole query – drop it and repeat
                    chunk.pop(idx - 1)
                    continue
                if len(chunk) > 1:                       # response too big, general error, incomplete response: in smaller pieces
                    size = max(1, len(chunk) // 2)
                    todo = chunk[size:] + todo
                    chunk = chunk[:size]
                    continue
                if err in (2, 5):                        # a single value the device does not have or cannot return
                    break
                raise SnmpError(f"zařízení vrátilo chybu SNMP: {ERRORS.get(err, err)}")
        return out

    def table(self, columns: dict[str, str], limit: int = 256, chunk: int = 8) -> dict[str, dict[str, Any]]:
        """Table by rows: {row index: {column key: value}} for the columns `columns` (key → column OID).

        One query asks for several columns at once (GETNEXT, for v2c GETBULK) – compared with walking column by column it
        is an order of magnitude fewer packets on small devices. A column the device does not have is simply skipped.
        When the device cannot handle such a wide query, it is narrowed (down to one column per query) and reading goes on."""
        out: dict[str, dict[str, Any]] = {}
        items = [(k, clean_oid(o)) for k, o in columns.items()]
        queue = [[[k, base, base] for k, base in items[at:at + chunk]] for at in range(0, len(items), chunk)]
        reps = 10
        while queue:
            active = queue.pop(0)                        # [key, column, last OID]
            guard = 0
            while active and guard < limit + 8:
                guard += 1
                if self.version == 1:
                    err, idx, binds = self._ask(GETNEXT, [a[2] for a in active])
                else:
                    err, idx, binds = self._ask(GETBULK, [a[2] for a in active], 0, reps)
                if err == 2:
                    # v1: the column (or everything after it) does not exist – drop the one the error points at, otherwise stop
                    if 1 <= idx <= len(active):
                        active.pop(idx - 1)
                        continue
                    break
                short = not err and self.version == 1 and len(binds) < len(active)     # v1 must return all columns
                if err or short:
                    if len(active) > 1:                  # narrower query: the second half of the columns is read afterwards
                        half = len(active) // 2
                        queue.insert(0, active[half:])
                        active = active[:half]
                        continue
                    if self.version != 1 and reps > 1:
                        reps = max(1, reps // 2)
                        continue
                    if err == 5:                         # a column the device cannot return is skipped
                        break
                    if err:
                        raise SnmpError(f"zařízení vrátilo chybu SNMP: {ERRORS.get(err, err)}")
                if not binds:
                    break
                n, done, moved = len(active), set(), False
                for j, (oid, v) in enumerate(binds):
                    a = active[j % n]
                    if a[0] in done:
                        continue
                    if v is END or not under(oid, a[1]) or _key(oid) <= _key(a[2]):
                        done.add(a[0])
                        continue
                    row = oid[len(a[1]) + 1:]
                    if len(out) < limit or row in out:
                        out.setdefault(row, {})[a[0]] = v
                    a[2] = oid
                    moved = True
                active = [a for a in active if a[0] not in done]
                if not moved:
                    break
        return out

    def walk(self, base: str, limit: int = 1024) -> list[tuple[str, Any]]:
        """Subtree `base` (one table column): [(oid, value)]; at most `limit` rows."""
        base = clean_oid(base)
        out: list[tuple[str, Any]] = []
        cur = base
        reps = 20
        while len(out) < limit:
            if self.version == 1:
                err, _idx, binds = self._ask(GETNEXT, [cur])
            else:
                err, _idx, binds = self._ask(GETBULK, [cur], 0, reps)
            if err == 2 or (not binds and not err):
                break
            if err and self.version != 1 and reps > 1:   # response too big: fewer rows per query
                reps = max(1, reps // 2)
                continue
            if err:
                raise SnmpError(f"zařízení vrátilo chybu SNMP: {ERRORS.get(err, err)}")
            done = False
            for oid, v in binds:
                if v is END or not under(oid, base) or _key(oid) <= _key(cur):
                    done = True
                    break
                out.append((oid, v))
                cur = oid
                if len(out) >= limit:
                    break
            if done:
                break
        return out
