"""Dangerous changes: steps of a reconcile plan that can cut a network device off, or everything behind it.

A dangerous step is red in the preview and is never deployed automatically – not on saving the intent, not by the
automatic reconcile, not in a bulk change. `plans.approve_plan` refuses a plan with such steps unless the caller
passes `danger_ok` (the confirmation a person ticks in the interface). One dangerous step holds the whole plan of the
device: the safe steps are not split off, so the device never stays halfway.

The switch part is classified where the change is computed (`switchcfg.reconcile`, it knows the uplink, the neighbours
and the clients). The gateway part (`gwcfg.reconcile`) describes its changes with fixed sentences – they are
recognised here.
"""
from __future__ import annotations

import re
from typing import Any

HELD = "změna obsahuje nebezpečné kroky – controller ji sám nenasadí, potvrď ji v náhledu"

UPLINK = "uplink – přes tento port jde správa zařízení i všechno za ním"
MGMT = "síť správy – při chybě se zařízení odřízne od controlleru"
MGMT_ADDR = "adresa správy – zařízení změní adresu, na které ho controller vidí"
LACP = "LACP – při přestavbě linka chvíli nejede; když druhá strana nesedí, zůstane rozpojená"

_GATEWAY = (
    (re.compile(r"^VPN server .+: zrušit"), "klienti VPN se odpojí a jejich přístupy zaniknou"),
    (re.compile(r"^DHCP server .+: zrušit$"), "zařízení v síti přestanou dostávat adresy"),
    (re.compile(r"^síť .+: adresa .+ → "), "změní se adresa brány v síti – zařízení v ní ztratí bránu, dokud si neobnoví adresu"),
    (re.compile(r"^zrušit síť na "), "síť na bráně zanikne – zařízení v ní zůstanou bez brány"),
    (re.compile(r"^správa routeru už ne z "), "z této adresy se už na bránu nedostaneš"),
)


def behind(name: str) -> str:
    return f"za portem je {name} – odřízne se i všechno za ním"


def clients(n: int) -> str:
    return f"v této síti je tu právě {n} klientů – přestanou fungovat" if n != 1 else \
        "v této síti je tu právě 1 klient – přestane fungovat"


def gateway(changes: list[str]) -> list[dict]:
    """The dangerous ones among the gateway's change descriptions."""
    out = []
    for c in changes:
        why = next((w for rx, w in _GATEWAY if rx.search(c)), None)
        if why:
            out.append({"change": c, "why": why})
    return out


def of_plan(changes: Any) -> list[dict]:
    """The dangerous steps stored with a plan (`config_plan.changes`)."""
    d = changes.get("danger") if isinstance(changes, dict) else None
    return [x for x in d if isinstance(x, dict) and x.get("change")] if isinstance(d, list) else []
