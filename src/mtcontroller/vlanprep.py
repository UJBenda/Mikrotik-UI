"""Site VLANs on an adopted switch without a clean takeover (without a reset).

After adoption the device has a bridge but knows nothing about the site networks. This plan (like a port change,
with automatic revert) adds all site networks to the bridge VLAN table – tagged on the uplink so traffic passes
on – and enables vlan-filtering. Then ports are only assigned (port editor, profile "Trunk – all VLANs"). Nothing
else changes: ports stay in VLAN 1 (PVID 1), management keeps running where it ran.

Uplink: the STP root port, ports to managed devices and the port where the bridge sees the MAC of the default
gateway (gateway ARP → bridge host). Management via a VLAN interface on the bridge → the bridge is tagged in that VLAN.
"""

from __future__ import annotations


from .portcfg import _rows, _true


def _bridge(inv: dict) -> str | None:
    """The bridge with the most ports (typically the only `bridge`)."""
    counts: dict[str, int] = {}
    for b in _rows(inv, "bridge_ports"):
        if not _true(b.get("dynamic")):
            counts[str(b.get("bridge"))] = counts.get(str(b.get("bridge")), 0) + 1
    return max(counts, key=lambda k: (counts[k], k == "bridge")) if counts else None


def status(inv: dict, intent: dict | None) -> dict | None:
    """For the UI: which site networks are missing on the device and whether vlan-filtering is on."""
    if not intent or not inv:
        return None
    bridge = _bridge(inv)
    if not bridge:
        return None
    have = set()
    for v in _rows(inv, "bridge_vlans"):
        if v.get("bridge") == bridge:
            for part in str(v.get("vlan-ids") or "").split(","):
                if "-" in part:
                    lo, _, hi = part.partition("-")
                    if lo.isdigit() and hi.isdigit():
                        have.update(range(int(lo), int(hi) + 1))
                elif part.isdigit():
                    have.add(int(part))
    vids = [int(n["vlan_id"]) for n in intent.get("networks") or []]
    br = next((b for b in _rows(inv, "bridges") if b.get("name") == bridge), {})
    return {"bridge": bridge, "site_vlans": vids, "missing": [v for v in vids if v != 1 and v not in have],
            "vlan_filtering": _true(br.get("vlan-filtering"))}
