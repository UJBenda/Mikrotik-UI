"""Abstraction of the tunnel provider (concentrator).

Today: a physical MikroTik with an SSTP server (`MikrotikProvider`), also several units.
Later: accel-ppp + RADIUS, where accounts are verified directly by the controller DB.
Nothing changes on devices in the field when the provider is replaced.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class TunnelAccount:
    username: str  # mtc-<serial number>
    password: str
    remote_address: str  # tunnel IP of the device
    comment: str  # tenant/site for orientation on the concentrator


class TunnelProvider(ABC):
    name: str

    @abstractmethod
    def ensure_account(self, account: TunnelAccount) -> None:
        """Creates or updates the account (idempotently)."""

    @abstractmethod
    def disable_account(self, username: str) -> None:
        """Disables the account and disconnects the active session."""

    @abstractmethod
    def active_sessions(self) -> dict[str, str]:
        """username -> tunnel IP of active sessions."""


def build_providers(settings) -> list[TunnelProvider]:
    from .mikrotik import MikrotikProvider

    if settings.tunnel.local:
        return []  # local mode: no concentrators
    if settings.tunnel.provider != "mikrotik":
        raise NotImplementedError("provider 'radius' zatím není implementovaný")
    return [MikrotikProvider.from_config(c) for c in settings.tunnel.concentrators]
