"""Tiered retention of controller backups (locally and in the cloud).

Three tiers that add up:
- `keep`    – the last N backups (a short history for a quick revert),
- `weekly`  – one backup from each of the last W weeks that have one,
- `monthly` – one backup from each of the last M months that have one.

The **oldest** backup of a period is kept (the first in the week / month): once it exists it no longer changes,
so it is not needlessly rewritten in the cloud. Example "14 backups back and monthly for a year" = keep 14, monthly 12.
The backup time is taken from the file name `mtc-<server>-YYYYmmdd-HHMMSS.mtcbak` (mtime changes when copying).
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Iterable

from .services import ServiceError

LIMITS = {"keep": (1, 365), "weekly": (0, 104), "monthly": (0, 120)}
LABELS = {"keep": "počet posledních záloh", "weekly": "počet týdenních záloh", "monthly": "počet měsíčních záloh"}


def stamp(name: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(name[-22:-7], "%Y%m%d-%H%M%S")
    except ValueError:
        return None


def number(key: str, v: Any) -> int:
    lo, hi = LIMITS[key]
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ServiceError(f"{LABELS[key]} {lo}–{hi}") from None
    if not lo <= n <= hi:
        raise ServiceError(f"{LABELS[key]} {lo}–{hi}")
    return n


def select_dated(items: Iterable[tuple[dt.datetime, Any]], keep: int, weekly: int = 0, monthly: int = 0) -> set:
    """Selection core over (time, key) pairs: returns the keys that stay."""
    dated = sorted(items, key=lambda x: x[0], reverse=True)   # newest first
    kept = {k for _, k in dated[:max(1, keep)]}
    for count, key in ((weekly, lambda d: tuple(d.isocalendar()[:2])), (monthly, lambda d: (d.year, d.month))):
        if count <= 0:
            continue
        first: dict[tuple, Any] = {}
        for d, k in dated:                 # goes from the newest → the last write of a period is its oldest backup
            first[key(d)] = k
        for period in sorted(first, reverse=True)[:count]:
            kept.add(first[period])
    return kept


def select(names: Iterable[str], keep: int, weekly: int = 0, monthly: int = 0) -> set[str]:
    """Which backups stay. Files without a time in the name are never deleted (they are not ours)."""
    names = list(names)
    kept = {n for n in names if not stamp(n)}
    return kept | select_dated([(stamp(n), n) for n in names if stamp(n)], keep, weekly, monthly)


def describe(keep: int, weekly: int = 0, monthly: int = 0) -> str:
    parts = [f"posledních {keep}"]
    if weekly:
        parts.append(f"týdenní {weekly}×")
    if monthly:
        parts.append(f"měsíční {monthly}×")
    return ", ".join(parts)
