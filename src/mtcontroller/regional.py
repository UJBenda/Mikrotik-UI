"""Regional defaults (time zone, Wi-Fi country, NTP) from `[site_defaults]`.

Set once at service start (`apply`); modules read them instead of hard-coded values.
Without `apply` the defaults for Czechia apply.
"""

from __future__ import annotations

from .config import SiteDefaults

_current = SiteDefaults()


def apply(settings) -> None:
    global _current
    _current = settings.site_defaults


def timezone() -> str:
    return _current.timezone


def country() -> str:
    return _current.country


def ntp_servers() -> list[str]:
    return list(_current.ntp)
