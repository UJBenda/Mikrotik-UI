"""Allocation of tunnel addresses.

The pool (e.g. 10.200.0.0/16) is split into blocks for tenants (default /24).
A device gets the first free address from its tenant's blocks. The first address of the whole pool is reserved for
the concentrator (PPP local-address).
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

Net = ipaddress.IPv4Network
Addr = ipaddress.IPv4Address


class PoolExhausted(RuntimeError):
    pass


def concentrator_address(pool: str) -> Addr:
    return next(ipaddress.ip_network(pool).hosts())


def next_tenant_block(pool: str, prefix: int, used: Iterable[str]) -> Net:
    net = ipaddress.ip_network(pool)
    taken = {ipaddress.ip_network(b) for b in used}
    for block in net.subnets(new_prefix=prefix):
        if any(block.overlaps(t) for t in taken):
            continue
        # the first block contains the concentrator address – skip
        if concentrator_address(pool) in block:
            continue
        return block
    raise PoolExhausted(f"v poolu {pool} už není volný blok /{prefix}")


def next_device_address(blocks: Iterable[str], used: Iterable[str]) -> Addr:
    taken = {ipaddress.ip_address(a.split("/")[0]) for a in used}
    for b in blocks:
        for host in ipaddress.ip_network(b).hosts():
            if host not in taken:
                return host
    raise PoolExhausted("tenant nemá volnou tunelovou adresu, přidělte další blok")
