"""LACP bonds of a device for the UI.

Bonds are part of the device intent of a managed switch (`intent.validate_device`, `switchcfg`) and are deployed by
the reconcile; a monitored switch is only read. The former plan generators for monitored switches (LACP, MLAG) were
removed in December 2026 – see "Monitored and managed" in docs/architecture.md.
"""

from __future__ import annotations

from .portcfg import _members, _rows, _true

PREFIX = "bond-mtc"  # the name of a bond the controller creates: bond-mtcN


def summarize_bonds(inv: dict) -> list[dict]:
    """Device bonds for the UI."""
    return [{"name": str(b.get("name")), "slaves": _members(b.get("slaves")), "mode": b.get("mode"),
             "mlag_id": b.get("mlag-id"), "running": _true(b.get("running")), "mtc": b.get("comment") == "mtc"}
            for b in _rows(inv, "bonds")]
