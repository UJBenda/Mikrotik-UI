"""Known issues of RouterOS versions that affect the controller.

Maintained by hand from MikroTik changelogs and the forum. The controller shows a warning on devices and at
adoption.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class KnownIssue:
    first: str  # first affected version (inclusive)
    fixed: str | None  # first fixed version; None = not fixed yet
    severity: str  # "critical" | "warning" | "info"
    text: str
    source: str


KNOWN_ISSUES: list[KnownIssue] = [
    KnownIssue("7.24", "7.24.5", "critical",
               "Scheduler s výchozím datem/časem startu se nespouští. Controller to obchází "
               "explicitním startem, ale doporučena aktualizace.",
               "https://forum.mikrotik.com/t/7-24-5-stable-is-released/273494"),
    KnownIssue("7.24", None, "warning",
               "Hlášený únik paměti u skriptů ze scheduleru s velkým výstupem (SUP-222576). "
               "Check-in skript výstup potlačuje; sleduj volnou paměť.",
               "https://forum.mikrotik.com/t/7-24-stable-is-released/272381?page=8"),
]

MIN_SUPPORTED = "7.12"


def parse(version: str) -> tuple[int, ...]:
    """'7.20.1 (stable)' -> (7, 20, 1). Beta/rc sort the SAME as the final version ('7.22rc1' == '7.22'):
    the version boundaries here watch since when something is in RouterOS (syntax, menus), and the beta/rc of that
    version already has it."""
    m = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", version or "")
    if not m:
        return (0,)
    return tuple(int(x) for x in m.groups(default="0"))


def channel(version: str) -> str:
    m = re.search(r"\(([a-z-]+)\)", version or "")
    return m.group(1) if m else ""


def issues_for(version: str) -> list[KnownIssue]:
    v = parse(version)
    out = []
    for i in KNOWN_ISSUES:
        if v >= parse(i.first) and (i.fixed is None or v < parse(i.fixed)):
            out.append(i)
    return out


def is_supported(version: str) -> bool:
    return parse(version) >= parse(MIN_SUPPORTED)
