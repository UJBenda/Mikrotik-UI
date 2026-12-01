"""Země a sítě (ASN) cílů provozu z databáze DB-IP Lite.

Data: https://db-ip.com/db/lite.php – „IP to Country Lite“ a „IP to ASN Lite“ ve formátu CSV, licence CC BY 4.0
(v rozhraní je proto u zemí uveden zdroj „IP Geolocation by DB-IP“). Controller si nic nestahuje sám: soubor
nahraje provozovatel příkazem `mtcontroller geoip-import`, případně si stažení pustí sám (`geoip-download`) –
controller u zákazníka se tak bez jeho vědomí nikam ven nepřipojuje.

Formát řádků: země `první_adresa,poslední_adresa,CC`; sítě `první_adresa,poslední_adresa,číslo_AS,název`.
Import celou sadu daného druhu nahradí v jedné transakci.
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
from typing import Any, Iterable, Iterator

from .db import Database, Tx, operator_scope
from .services import ServiceError

KINDS = ("country", "asn")
BATCH = 2000
MAX_ROWS = 3_000_000
URLS = {"country": "https://download.db-ip.com/free/dbip-country-lite-{ym}.csv.gz",
        "asn": "https://download.db-ip.com/free/dbip-asn-lite-{ym}.csv.gz"}
ATTRIBUTION = "IP Geolocation by DB-IP"


def parse(kind: str, lines: Iterable[str]) -> Iterator[tuple[str, str, str]]:
    """Řádky CSV → (první, poslední, hodnota). Vadné řádky se přeskakují; soukromé a nesmyslné rozsahy také."""
    if kind not in KINDS:
        raise ServiceError("druh databáze je country nebo asn")
    for row in csv.reader(lines):
        if len(row) < (3 if kind == "country" else 4):
            continue
        try:
            a, b = ipaddress.ip_address(row[0].strip()), ipaddress.ip_address(row[1].strip())
        except ValueError:
            continue
        if a.version != b.version or b < a:
            continue
        if kind == "country":
            cc = row[2].strip().upper()
            if len(cc) != 2 or not cc.isalpha() or cc == "ZZ":
                continue
            yield str(a), str(b), cc
        else:
            num = row[2].strip()
            if not num.isdigit() or num == "0":
                continue
            yield str(a), str(b), f"AS{num} {row[3].strip()}"[:120]


def open_text(path: str) -> io.TextIOBase:
    """Soubor CSV nebo CSV.gz jako text."""
    if str(path).endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace", newline="")
    return open(path, encoding="utf-8", errors="replace", newline="")


def load(db: Database, kind: str, lines: Iterable[str], source: str) -> int:
    """Nahradí celou sadu druhu `kind`. Vrací počet rozsahů; prázdný nebo nečitelný soubor nic nesmaže."""
    n = 0
    with operator_scope(db) as tx:
        tx.execute("DELETE FROM geo_range WHERE kind = %(k)s", {"k": kind})
        batch: list[dict] = []

        def flush() -> None:
            if batch:
                tx.execute(
                    """INSERT INTO geo_range (kind, start, stop, value)
                       SELECT %(k)s, x.a::inet, x.b::inet, x.v FROM jsonb_to_recordset(%(rows)s::jsonb) AS x(a text, b text, v text)
                       ON CONFLICT (kind, start) DO NOTHING""", {"k": kind, "rows": list(batch)})
                batch.clear()

        for a, b, v in parse(kind, lines):
            batch.append({"a": a, "b": b, "v": v})
            n += 1
            if n > MAX_ROWS:
                raise ServiceError("soubor má příliš mnoho řádků – není to databáze DB-IP Lite?")
            if len(batch) >= BATCH:
                flush()
        flush()
        if not n:
            raise ServiceError("v souboru není žádný platný rozsah – čekám CSV z DB-IP Lite")   # rollback: stará data zůstanou
        tx.execute(
            """INSERT INTO geo_meta (kind, rows, source) VALUES (%(k)s, %(n)s, %(s)s)
               ON CONFLICT (kind) DO UPDATE SET rows = EXCLUDED.rows, source = EXCLUDED.source, loaded_at = now()""",
            {"k": kind, "n": n, "s": str(source)[:200]})
    return n


def status(tx: Tx) -> dict:
    out: dict[str, Any] = {k: None for k in KINDS}
    for r in tx.fetchall("SELECT kind, loaded_at, rows, source FROM geo_meta"):
        out[r["kind"]] = {"loaded_at": r["loaded_at"], "rows": r["rows"], "source": r["source"]}
    out["attribution"] = ATTRIBUTION if out["country"] or out["asn"] else None
    return out


def lookup(tx: Tx, ips: Iterable[str]) -> dict[str, dict]:
    """{adresa: {"cc": kód země | None, "asn": "AS… název" | None}} pro veřejné adresy; soukromé se nehledají."""
    want = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_global:
            want.append(str(a))
    if not want or not tx.fetchone("SELECT 1 FROM geo_meta LIMIT 1"):
        return {}
    rows = tx.fetchall(
        """SELECT x.ip,
                  (SELECT g.value FROM geo_range g WHERE g.kind = 'country' AND g.start <= x.ip::inet
                   ORDER BY g.start DESC LIMIT 1) AS cc,
                  (SELECT g.stop >= x.ip::inet FROM geo_range g WHERE g.kind = 'country' AND g.start <= x.ip::inet
                   ORDER BY g.start DESC LIMIT 1) AS cc_ok,
                  (SELECT g.value FROM geo_range g WHERE g.kind = 'asn' AND g.start <= x.ip::inet
                   ORDER BY g.start DESC LIMIT 1) AS asn,
                  (SELECT g.stop >= x.ip::inet FROM geo_range g WHERE g.kind = 'asn' AND g.start <= x.ip::inet
                   ORDER BY g.start DESC LIMIT 1) AS asn_ok
           FROM unnest(string_to_array(%(l)s::text, ',')) AS x(ip)""", {"l": ",".join(sorted(set(want)))})
    return {r["ip"]: {"cc": r["cc"] if r["cc_ok"] else None, "asn": r["asn"] if r["asn_ok"] else None} for r in rows}


def download(kind: str, dest: str, ym: str, timeout: float = 60.0) -> str:
    """Stáhne soubor DB-IP Lite za měsíc `ym` (RRRR-MM) do `dest`. Jen na výslovný příkaz provozovatele."""
    import urllib.request

    url = URLS[kind].format(ym=ym)
    req = urllib.request.Request(url, headers={"User-Agent": "mtcontroller geoip"})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:   # noqa: S310 – pevná https adresa
        total = 0
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            total += len(chunk)
            if total > 200 * 1024 * 1024:
                raise ServiceError("stahovaný soubor je nečekaně velký")
            f.write(chunk)
    return url
