"""Malý klient SNMP v1 a v2c – jen čtení (GET, GETNEXT, GETBULK) přes UDP.

Jen stdlib: BER kódování je pár desítek řádků a v Debianu tak nepřibývá závislost. SNMPv3 (šifrování
a přihlášení uživatelem) tu není; community jde u v1/v2c sítí nešifrovaně, proto se používá jen ke čtení
a v síti správy. Všechny délky a počty se hlídají – odpověď je cizí vstup.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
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
    """Zpráva SNMP. `version` 1 nebo 2 (v2c); u GETBULK jdou místo chybových polí non-repeaters a max-repetitions."""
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
    return None                                          # NULL a neznámé typy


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


# --- pomocné převody ------------------------------------------------------------------------------------------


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
    def __init__(self, host: str, port: int = 161, community: str = "public", version: int = 2, timeout: float = 2.0,
                 retries: int = 1) -> None:
        if version not in (1, 2):
            raise SnmpError("podporované je SNMP v1 a v2c")
        self.version, self.community, self.timeout, self.retries = version, community, timeout, retries
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(fam, socket.SOCK_DGRAM)
        self._sock.settimeout(timeout)
        self._sock.connect((host, port))                 # spojený UDP soket: jiné odesílatele jádro zahodí
        self.requests = 0

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _ask(self, pdu: int, oids: list[str], non_rep: int = 0, max_rep: int = 0) -> tuple[int, int, list[tuple[str, Any]]]:
        rid = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
        pkt = encode_request(self.version, self.community, pdu, rid, oids, non_rep, max_rep)
        for _ in range(self.retries + 1):
            self.requests += 1
            try:
                self._sock.send(pkt)
                for _ in range(8):                       # starší opožděné odpovědi (jiné request-id) přeskočit
                    got, err, idx, binds = decode_response(self._sock.recv(MAX_PACKET))
                    if got == rid:
                        return err, idx, binds
            except socket.timeout:
                continue
            except OSError as e:
                raise SnmpError(f"zařízení na SNMP neodpovídá ({type(e).__name__})") from None
        raise Timeout("zařízení na SNMP neodpovídá (špatná community, verze, nebo filtr)")

    def get(self, oids: list[str]) -> dict[str, Any]:
        """Hodnoty pro daná OID; co zařízení nemá, ve výsledku chybí."""
        out: dict[str, Any] = {}
        todo = [clean_oid(o) for o in oids]
        while todo:
            chunk, todo = todo[:20], todo[20:]
            while chunk:
                err, idx, binds = self._ask(GET, chunk)
                if err == 0:
                    out.update({o: v for o, v in binds if v is not MISSING and v is not END})
                    break
                if err == 2 and 1 <= idx <= len(chunk):  # v1: jedno chybějící OID shodí celý dotaz – vyřadit a zopakovat
                    chunk.pop(idx - 1)
                    continue
                if err == 1 and len(chunk) > 1:
                    todo = chunk[len(chunk) // 2:] + todo
                    chunk = chunk[:len(chunk) // 2]
                    continue
                raise SnmpError(f"zařízení vrátilo chybu SNMP: {ERRORS.get(err, err)}")
        return out

    def table(self, columns: dict[str, str], limit: int = 256, chunk: int = 8) -> dict[str, dict[str, Any]]:
        """Tabulka po řádcích: {index řádku: {klíč sloupce: hodnota}} pro sloupce `columns` (klíč → OID sloupce).

        Na jeden dotaz se ptá na několik sloupců najednou (GETNEXT, u v2c GETBULK) – proti procházení sloupec po
        sloupci je to u malých zařízení řádově méně paketů. Sloupec, který zařízení nemá, se prostě vynechá."""
        out: dict[str, dict[str, Any]] = {}
        items = [(k, clean_oid(o)) for k, o in columns.items()]
        for at in range(0, len(items), chunk):
            active = [[k, base, base] for k, base in items[at:at + chunk]]       # [klíč, sloupec, poslední OID]
            guard = 0
            while active and guard < limit + 8:
                guard += 1
                if self.version == 1:
                    err, idx, binds = self._ask(GETNEXT, [a[2] for a in active])
                else:
                    err, idx, binds = self._ask(GETBULK, [a[2] for a in active], 0, 10)
                if err == 2:
                    # v1: sloupec (nebo vše za ním) neexistuje – vyřadit ten, na který chyba ukazuje, jinak skončit
                    if 1 <= idx <= len(active):
                        active.pop(idx - 1)
                        continue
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
        """Podstrom `base` (jeden sloupec tabulky): [(oid, hodnota)]; nejvýš `limit` řádků."""
        base = clean_oid(base)
        out: list[tuple[str, Any]] = []
        cur = base
        while len(out) < limit:
            if self.version == 1:
                err, _idx, binds = self._ask(GETNEXT, [cur])
            else:
                err, _idx, binds = self._ask(GETBULK, [cur], 0, 20)
            if err == 2 or not binds:
                break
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
