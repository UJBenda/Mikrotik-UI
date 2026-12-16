"""Device configuration security audit (read-only, from the inventory).

Checks according to MikroTik's router hardening recommendations. Every finding has a severity, a short description
and a suggested fix (RouterOS command). The controller changes nothing – the fix is up to the admin (later as a
change plan with rollback).

Critical findings (public IP without an input filter, open DNS resolver) lead to the `security_exposed` alert.
"""

from __future__ import annotations

import ipaddress
from typing import Any

# services without encryption
_PLAINTEXT = {"telnet": "Telnet", "ftp": "FTP", "www": "WebFig přes HTTP", "api": "API (8728) bez TLS"}
_ENCRYPTED = {"ssh", "winbox", "api-ssl", "www-ssl"}


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _obj(inv: dict, key: str) -> dict:
    v = inv.get(key)
    return v if isinstance(v, dict) else {}


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def public_addresses(inv: dict) -> list[str]:
    out = []
    for a in _rows(inv, "addresses"):
        if _true(a.get("disabled")):
            continue
        try:
            ip = ipaddress.ip_interface(str(a.get("address"))).ip
        except ValueError:
            continue
        if ip.version == 4 and ip.is_global:
            out.append(f"{ip} ({a.get('interface')})")
    return out


def input_catch_all(inv: dict) -> bool:
    """Does the input chain have a rule that drops "everything else" (possibly from the WAN interface)?
    Rules limited to a protocol, port, source address or only 'invalid' do not count."""
    for r in _rows(inv, "fw_filter"):
        if r.get("chain") != "input" or _true(r.get("disabled")) or _true(r.get("dynamic")):
            continue
        if r.get("action") not in ("drop", "reject", "tarpit"):
            continue
        if any(r.get(k) for k in ("protocol", "dst-port", "src-address", "src-address-list")):
            continue
        if r.get("connection-state") and set(str(r["connection-state"]).split(",")) <= {"invalid"}:
            continue
        return True
    return False


# default feature state by device-mode (RouterOS 7.17+, MikroTik manual): home / basic / advanced / rose
DM_DEFAULTS = {
    "fetch": {"home": False, "basic": True, "advanced": True, "enterprise": True, "rose": True},
    "scheduler": {"home": False, "basic": True, "advanced": True, "enterprise": True, "rose": True},
    "bandwidth-test": {"home": False, "basic": False, "advanced": True, "enterprise": True, "rose": True},
    "sniffer": {"home": False, "basic": True, "advanced": True, "enterprise": True, "rose": True},
}


def device_mode(inv: dict) -> dict | None:
    """Mode and state of features the controller uses ({mode, flagged, features: {fetch: bool, …}}).
    None = the device has no device-mode or the inventory has not read it yet. An empty value = the mode's default state."""
    dm = _obj(inv, "device_mode")
    if not dm or not dm.get("mode"):
        return None
    mode = str(dm["mode"]).lower()
    feats = {}
    for f, defaults in DM_DEFAULTS.items():
        v = dm.get(f)
        feats[f] = _true(v) if v not in (None, "") else defaults.get(mode, True)
    return {"mode": mode, "flagged": _true(dm.get("flagged")), "features": feats}


def audit(inv: dict) -> list[dict]:
    if not inv:
        return []
    out: list[dict] = []

    def add(sev: str, code: str, text: str, fix: str = "") -> None:
        out.append({"severity": sev, "code": code, "text": text, "fix": fix})

    pub = public_addresses(inv)
    guarded = input_catch_all(inv)
    if pub and "fw_filter" in inv and not guarded:
        add("critical", "no_input_firewall",
            f"veřejná IP {', '.join(pub)} a input chain nic nezahazuje – router je otevřený z internetu",
            '/ip firewall filter add chain=input in-interface-list=!LAN action=drop comment="drop all not from LAN"')
    dns = _obj(inv, "dns")
    if _true(dns.get("allow-remote-requests")) and pub and not guarded and "fw_filter" in inv:
        add("critical", "open_resolver", "DNS odpovídá z internetu (otevřený resolver – zneužití k DDoS)",
            "/ip dns set allow-remote-requests=no  nebo firewall na input udp/tcp 53 z WAN")

    for s in _rows(inv, "ip_services"):
        name = str(s.get("name") or "")
        if _true(s.get("disabled")) or name.startswith("mtc"):
            continue
        restricted = bool(str(s.get("address") or "").strip())
        if name in _PLAINTEXT:
            add("warning" if not restricted else "info", f"service_{name}",
                f"{_PLAINTEXT[name]} je zapnuté{'' if restricted else ' a dostupné odkudkoli'} – nešifrovaný provoz",
                f"/ip service set {name} disabled=yes")
        elif name in _ENCRYPTED and not restricted and pub:
            add("info", f"service_{name}_open", f"{name} není omezené na adresy správy",
                f"/ip service set {name} address=<síť správy>")

    for u in _rows(inv, "users"):
        if str(u.get("name")) == "admin" and not _true(u.get("disabled")):
            add("info", "default_admin", "výchozí uživatel „admin“ existuje – cíl útoků hrubou silou",
                "vytvoř vlastní účet ve skupině full, pak /user disable admin")
            break

    for key, label in (("mac_server", "MAC-Telnet"), ("mac_winbox", "MAC-Winbox")):
        if str(_obj(inv, key).get("allowed-interface-list")) == "all":
            add("warning", f"{key}_all", f"{label} povolený na všech rozhraních (i WAN)",
                f"/tool mac-server{' mac-winbox' if key == 'mac_winbox' else ''} set allowed-interface-list=LAN")
    if str(_obj(inv, "neighbor_discovery").get("discover-interface-list")) == "all":
        add("info", "discovery_all", "neighbor discovery (MNDP/LLDP/CDP) na všech rozhraních – prozrazuje model a verzi",
            "/ip neighbor discovery-settings set discover-interface-list=LAN")

    if _true(_obj(inv, "snmp").get("enabled")):
        for c in _rows(inv, "snmp_communities"):
            if c.get("is_public") and not _true(c.get("disabled")):
                add("warning", "snmp_public",
                    "SNMP s výchozí komunitou „public“" + (" dostupnou odkudkoli" if c.get("open") else ""),
                    "/snmp community set public name=<tajné jméno> addresses=<monitoring>")
                break
    for key, label in (("socks", "SOCKS proxy"), ("proxy", "HTTP proxy")):
        if _true(_obj(inv, key).get("enabled")):
            add("warning", f"{key}_enabled", f"{label} je zapnutá – častý znak kompromitace", f"/ip {key} set enabled=no")
    if _true(_obj(inv, "upnp").get("enabled")):
        add("warning", "upnp_enabled", "UPnP je zapnuté – zařízení v síti si sama otevírají porty z internetu",
            "/ip upnp set enabled=no")
    if str(_obj(inv, "smb").get("enabled")).lower() in ("true", "yes"):
        add("warning", "smb_enabled", "sdílení souborů (SMB) běží přímo na routeru", "/ip smb set enabled=no")
    ssh_on = any(str(s.get("name")) == "ssh" and not _true(s.get("disabled")) for s in _rows(inv, "ip_services"))
    ssh = _obj(inv, "ssh")
    if ssh_on and ssh and "strong-crypto" in ssh and not _true(ssh.get("strong-crypto")):
        add("info", "ssh_weak_crypto", "SSH povoluje i slabé šifry (strong-crypto=no)", "/ip ssh set strong-crypto=yes")
    if ssh_on and str(ssh.get("forwarding-enabled") or "no").lower() not in ("no", "false"):
        add("info", "ssh_forwarding", "SSH dovoluje přesměrování portů – router jde použít jako tunel do sítě",
            "/ip ssh set forwarding-enabled=no")
    if _true(_obj(inv, "bw_server").get("enabled")):
        add("info", "bw_server", "bandwidth-test server je zapnutý", "/tool bandwidth-server set enabled=no")
    if _true(_obj(inv, "romon").get("enabled")):
        add("info", "romon", "RoMON je zapnutý", "/tool romon set enabled=no (pokud ho nepoužíváš)")

    dm = device_mode(inv)
    if dm and dm["flagged"]:
        add("critical", "device_mode_flagged",
            "RouterOS při startu našel podezřelou konfiguraci (device-mode flagged), vypnul ji a zablokoval část "
            "funkcí – zařízení mohlo být napadené: zkontroluj skripty, plánovač, uživatele a proxy",
            "po kontrole /system/device-mode/update flagged=no, potvrdit tlačítkem nebo vypnutím napájení, "
            "pak změnit všechna hesla a aktualizovat RouterOS")
    if dm and not (dm["features"]["fetch"] and dm["features"]["scheduler"]):
        off = ", ".join(f for f in ("fetch", "scheduler") if not dm["features"][f])
        add("warning", "device_mode_mgmt",
            f"device-mode (režim {dm['mode']}) zakazuje {off} – controller nemůže posílat změny, aktualizace ani "
            f"zálohy přes check-in",
            "/system/device-mode/update fetch=yes scheduler=yes  a do 5 minut potvrdit tlačítkem reset/mode nebo vypnutím napájení")
    order = {"critical": 0, "warning": 1, "info": 2}
    out.sort(key=lambda f: order[f["severity"]])
    return out


# --- one-click fixes ------------------------------------------------------------------------
# Only findings with an exact, reversible command without substitution (no "<management network>") and without risk of losing
# management: the controller runs over www-ssl in the tunnel, check-in over fetch. The fix is a plan with commit-confirm.
FIXES: dict[str, tuple[str, str, str]] = {
    # code: (description, command, revert)
    "service_telnet": ("vypnout Telnet", "/ip service set telnet disabled=yes", "/ip service set telnet disabled=no"),
    "service_ftp": ("vypnout FTP", "/ip service set ftp disabled=yes", "/ip service set ftp disabled=no"),
    "service_www": ("vypnout WebFig přes HTTP (zůstane HTTPS)", "/ip service set www disabled=yes",
                    "/ip service set www disabled=no"),
    "service_api": ("vypnout API bez TLS", "/ip service set api disabled=yes", "/ip service set api disabled=no"),
    "socks_enabled": ("vypnout SOCKS proxy", "/ip socks set enabled=no", "/ip socks set enabled=yes"),
    "proxy_enabled": ("vypnout HTTP proxy", "/ip proxy set enabled=no", "/ip proxy set enabled=yes"),
    "bw_server": ("vypnout bandwidth-test server", "/tool bandwidth-server set enabled=no",
                  "/tool bandwidth-server set enabled=yes"),
}
FIX_SECTIONS = ["ip_services", "socks", "proxy", "bw_server"]


def fixable(findings: list[dict]) -> list[dict]:
    """Findings extended with the one-click fix option (fixable, fix_label)."""
    return [dict(f, fixable=f.get("code") in FIXES, fix_label=FIXES.get(f.get("code"), ("",))[0]) for f in findings]


def fix_scripts(codes: list[str], findings: list[dict]) -> tuple[str, str, list[str]]:
    """(script, revert, descriptions) for selected codes the device really has as findings."""
    present = {f.get("code") for f in findings}
    chosen = [c for c in dict.fromkeys(codes) if c in FIXES and c in present]
    if not chosen:
        raise ValueError("žádný z vybraných nálezů nejde opravit automaticky (nebo už je opravený)")
    apply = "\n".join(FIXES[c][1] for c in chosen) + "\n"
    revert = "\n".join(FIXES[c][2] for c in reversed(chosen)) + "\n"
    return apply, revert, [FIXES[c][0] for c in chosen]
