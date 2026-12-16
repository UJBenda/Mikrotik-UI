"""Inventura zařízení přes REST (jen čtení) a metriky rozhraní.

Sbírá se jen to, co je potřeba pro přehled, analýzu VLAN/NTP a topologii.
Žádná sekce nesmí obsahovat hesla (uživatelé, PPP secrety, wifi klíče se
nečtou). Chybějící menu (např. /system/routerboard na CHR) se přeskočí.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from . import porthealth
from .db import Database, operator_scope, tenant_scope
from .rosapi import PinMismatch, RosApi, RosApiError

log = logging.getLogger("mtc.inventory")
_HOUR = timedelta(hours=1)


@dataclass(frozen=True)
class Section:
    name: str
    path: str
    proplist: str | None = None
    # filtr REST (?pole=hodnota) – např. jen výchozí routa, ne celá BGP tabulka
    query: tuple[tuple[str, str], ...] = ()


# Sekce, které se mění jen zásahem správce (nastavení služeb, uživatelé, firewall, balíčky…). Čtou se jen při plné
# inventuře – jednou za SLOW_EVERY_MIN a hned po změně konfigurace přes controller. Ostatní (stav, porty, klienti,
# tabulka MAC adres) jdou při každé inventuře. Důvod: každý dotaz REST stojí slabé zařízení (CRS1xx, hAP lite)
# znatelný kus procesoru a 66 dotazů každých pět minut je na 400MHz jádře vidět.
SLOW_EVERY_MIN = 60
SLOW = frozenset({
    "routerboard", "packages", "update", "switch", "mlag", "switch_rules", "bridge_filters", "ntp_server",
    "dhcp_options", "dhcp_networks", "ip_pools", "dhcp_relays", "dhcp_alerts", "ip_services", "users", "mac_server",
    "mac_winbox", "neighbor_discovery", "dns", "snmp", "socks", "proxy", "bw_server", "romon", "device_mode", "upnp", "smb", "ssh",
    "fw_filter", "fw_nat", "fw_admin", "fw_addrlists", "if_lists", "if_list_members", "scripts", "wifi_prov",
    "wifi_capsman", "wifi_cap", "bridge_cost", "routes_static", "routing_tables", "routing_rules", "fw_mangle",
    "dhcp_client_tables", "pppoe_client_tables", "dns_static", "ipsix_pools", "ipsix_routes", "ipsix_settings", "ipsix_nd",
    "ipsix_fw_filter"})

SECTIONS: list[Section] = [
    Section("identity", "/system/identity"),
    Section("resource", "/system/resource"),
    Section("routerboard", "/system/routerboard"),
    Section("clock", "/system/clock"),
    Section("packages", "/system/package", "name,version,disabled,build-time"),
    Section("update", "/system/package/update"),
    Section("interfaces", "/interface",
            "name,type,mac-address,running,disabled,mtu,comment,rx-byte,tx-byte,rx-packet,tx-packet,rx-error,tx-error,"
            "rx-drop,tx-drop,link-downs,last-link-up-time,slave,dynamic"),
    Section("ethernet", "/interface/ethernet", "name,default-name,switch,poe-out,loop-protect,loop-protect-status,disabled"),
    Section("switch", "/interface/ethernet/switch", "name,type,l3-hw-offloading"),
    # PoE hlídač (power-cycle při ztrátě pingu) – nastavení je v podmenu poe
    Section("poe", "/interface/ethernet/poe",
            "name,poe-out,power-cycle-ping-enabled,power-cycle-ping-address,power-cycle-ping-timeout,power-cycle-interval"),
    Section("bonds", "/interface/bonding",
            "name,slaves,mode,transmit-hash-policy,lacp-rate,mlag-id,disabled,running,comment"),
    Section("mlag", "/interface/bridge/mlag"),
    # zamknutí portu: pravidla controlleru (komentář mtc-lock) v ACL switche a bridge filtru
    Section("switch_rules", "/interface/ethernet/switch/rule",
            "switch,ports,src-mac-address,new-dst-ports,disabled,comment"),
    Section("bridge_filters", "/interface/bridge/filter",
            "chain,in-interface,src-mac-address,action,disabled,comment"),
    Section("bridges", "/interface/bridge",
            "name,vlan-filtering,protocol-mode,pvid,frame-types,ingress-filtering,disabled,comment,priority,"
            "dhcp-snooping,add-dhcp-option82,igmp-snooping,mtu,mlag-peer-port,mlag-priority,region-name,region-revision"),
    # způsob počítání ceny portu (short/long, RouterOS 7.13+) – zvlášť, ať starší verze kvůli neznámému poli
    # nepřijdou o celou sekci `bridges`; musí být na všech switchích lokality stejný
    Section("bridge_cost", "/interface/bridge", "name,port-cost-mode"),
    Section("bridge_ports", "/interface/bridge/port",
            "bridge,interface,pvid,frame-types,ingress-filtering,hw,disabled,inactive,dynamic,comment,edge,trusted,learn"),
    Section("bridge_vlans", "/interface/bridge/vlan",
            "bridge,vlan-ids,tagged,untagged,current-tagged,current-untagged,disabled,dynamic,comment"),
    Section("vlans", "/interface/vlan", "name,vlan-id,interface,disabled,comment"),
    Section("addresses", "/ip/address", "address,interface,network,disabled,dynamic"),
    Section("neighbors", "/ip/neighbor",
            "interface,address,mac-address,identity,platform,board,version,interface-name,system-caps,system-caps-enabled,"
            "discovered-by"),
    Section("ntp_client", "/system/ntp/client"),
    Section("ntp_server", "/system/ntp/server"),
    Section("dhcp_servers", "/ip/dhcp-server", "name,interface,disabled,address-pool,lease-time"),
    Section("dhcp_options", "/ip/dhcp-server/option", "name,code,value,comment"),
    Section("dhcp_networks", "/ip/dhcp-server/network", "address,gateway,dns-server,ntp-server,domain,dhcp-option,comment"),
    Section("ip_pools", "/ip/pool", "name,ranges,next-pool"),
    Section("dhcp_relays", "/ip/dhcp-relay", "name,interface,dhcp-server,local-address,disabled"),
    # DHCP alert = detekce cizích DHCP serverů (unknown-server)
    Section("dhcp_alerts", "/ip/dhcp-server/alert",
            "interface,valid-server,unknown-server,alert-timeout,disabled,comment"),
    # klienti
    Section("dhcp_leases", "/ip/dhcp-server/lease",
            "address,active-address,mac-address,active-mac-address,host-name,server,status,last-seen,dynamic,"
            "comment,dhcp-option,address-lists,block-access,expires-after,disabled"),
    Section("arp", "/ip/arp", "address,mac-address,interface,dynamic,complete"),
    Section("bridge_hosts", "/interface/bridge/host", "mac-address,on-interface,vid,bridge,local,external,dynamic"),
    Section("wifi_clients", "/interface/wifi/registration-table",
            "interface,mac-address,ssid,signal,tx-rate,rx-rate,uptime,bytes,last-ip"),
    Section("wireless_clients", "/interface/wireless/registration-table",
            "interface,mac-address,signal-strength,tx-rate,rx-rate,uptime,bytes,last-ip"),
    # wifi rádia a CAPsMAN (bez .proplist – ploché klíče "configuration.ssid" apod.;
    # tajemství odstraní _scrub)
    Section("wifi", "/interface/wifi"),
    # 60 GHz (Wireless Wire, LHG 60…): vlastní ovladač; protistranu dává až monitor (viz _collect_into)
    # (jméno sekce smí být jen z písmen a podtržítek – proto „wgig“, ne „w60g“)
    Section("wgig", "/interface/w60g", "name,mac-address,mode,disabled,frequency,ssid"),
    Section("wireless", "/interface/wireless",
            "name,mac-address,ssid,mode,band,frequency,channel-width,running,disabled,master-interface,"
            "interface-type,comment"),
    # STP stav portů zvlášť (mění se často – nesmí do bridge_ports, ze kterých se počítá basis plánů)
    Section("stp_ports", "/interface/bridge/port",
            ".id,interface,bridge,role,edge-port,point-to-point-port,forwarding,learning,root-path-cost,"
            "designated-bridge,path-cost,inactive,disabled"),
    # bezpečnostní audit (hardening.py) – jen nastavení, žádná tajemství
    Section("ip_services", "/ip/service", "name,port,disabled,address,certificate"),
    Section("users", "/user", "name,group,disabled,address"),
    Section("mac_server", "/tool/mac-server", "allowed-interface-list"),
    Section("mac_winbox", "/tool/mac-server/mac-winbox", "allowed-interface-list"),
    Section("neighbor_discovery", "/ip/neighbor/discovery-settings", "discover-interface-list,protocol"),
    Section("dns", "/ip/dns", "allow-remote-requests,servers,dynamic-servers"),
    # IP Cloud (DDNS jméno brány pro VPN, veřejná adresa podle cloudu MikroTiku – rozdíl proti lince = CGNAT)
    Section("cloud", "/ip/cloud", "ddns-enabled,dns-name,public-address,status"),
    # IPv6 brány (ipv6gw.py): prefix od poskytovatele, adresy sítí, firewall IPv6
    Section("ipsix_dhcp_client", "/ipv6/dhcp-client",
            "interface,request,pool-name,pool-prefix-length,prefix,address,status,disabled,add-default-route,comment"),
    Section("ipsix_addresses", "/ipv6/address", "address,interface,from-pool,advertise,dynamic,disabled,comment,link-local"),
    Section("ipsix_pools", "/ipv6/pool", "name,prefix,prefix-length,dynamic"),
    Section("ipsix_routes", "/ipv6/route", "dst-address,gateway,comment,disabled", (("dynamic", "false"),)),
    Section("ipsix_settings", "/ipv6/settings", "accept-router-advertisements,forward,disable-ipv6"),
    Section("ipsix_nd", "/ipv6/nd", "interface,advertise-dns,default,disabled"),
    Section("ipsix_fw_filter", "/ipv6/firewall/filter",
            "chain,action,comment,disabled,dynamic,connection-state,protocol,dst-port,src-address,in-interface-list,"
            "out-interface-list"),
    # statické záznamy DNS (mtc-dns spravuje controller, ostatní jen ukazuje)
    Section("dns_static", "/ip/dns/static", "name,type,address,cname,disabled,dynamic,comment"),
    Section("snmp", "/snmp", "enabled"),
    Section("socks", "/ip/socks", "enabled"),
    Section("proxy", "/ip/proxy", "enabled"),
    Section("bw_server", "/tool/bandwidth-server", "enabled,authenticate"),
    Section("romon", "/tool/romon", "enabled"),
    # device-mode (7.13+): co RouterOS na zařízení zakazuje; flagged = RouterOS zařízení označil za podezřelé
    Section("device_mode", "/system/device-mode"),
    Section("upnp", "/ip/upnp", "enabled"),
    Section("smb", "/ip/smb", "enabled"),
    Section("ssh", "/ip/ssh", "strong-crypto,forwarding-enabled"),
    Section("fw_filter", "/ip/firewall/filter",
            "chain,action,disabled,dynamic,in-interface,in-interface-list,out-interface,out-interface-list,"
            "src-address,src-address-list,dst-address,dst-address-list,connection-state,connection-nat-state,"
            "protocol,src-port,dst-port,port,jump-target,log,time,comment,bytes,packets,invalid,ipsec-policy,"
            "connection-mark,packet-mark,routing-mark,src-mac-address,layer7-protocol,content,icmp-options,"
            "tcp-flags,limit,connection-limit,dst-address-type,src-address-type,hotspot,in-bridge-port,out-bridge-port"),
    Section("fw_nat", "/ip/firewall/nat",
            "chain,action,disabled,dynamic,in-interface,in-interface-list,out-interface,out-interface-list,"
            "src-address,src-address-list,dst-address,dst-address-list,protocol,dst-port,to-addresses,to-ports,"
            "comment,bytes,packets,invalid"),
    # řízená brána: kdo smí spravovat router (address-list mtc-admin z fwmatrix)
    Section("fw_admin", "/ip/firewall/address-list", "list,address,dynamic,disabled", (("list", "mtc-admin"),)),
    # ručně vedené seznamy adres: matice zón podle nich pozná, kterých zón se pravidlo týká (dynamické se nečtou)
    Section("fw_addrlists", "/ip/firewall/address-list", "list,address,disabled", (("dynamic", "false"),)),
    Section("if_lists", "/interface/list", "name,builtin,include,exclude,comment"),
    Section("if_list_members", "/interface/list/member", "list,interface,disabled,dynamic"),
    # WAN: výchozí routy (jen 0.0.0.0/0) a DHCP klient – pro pohled Infrastruktura
    Section("routes_default", "/ip/route", "dst-address,gateway,immediate-gw,distance,active,disabled,comment,routing-table,"
            "check-gateway,scope,target-scope,dynamic", (("dst-address", "0.0.0.0/0"),)),
    Section("dhcp_client", "/ip/dhcp-client",
            "interface,address,gateway,dhcp-server,status,disabled,add-default-route,use-peer-dns,comment,script"),
    # Linky a směrování (wanconf.py) – jen čtení. Statické trasy (rekurzivní hlídání linek, trasy v tabulkách),
    # tabulky a pravidla (směrování sítí přes jinou linku), mangle (značky pro směrování a rozkládání zátěže).
    # Dynamické trasy (připojené sítě, BGP, OSPF) se nečtou – můžou jich být tisíce.
    Section("routes_static", "/ip/route", "dst-address,gateway,immediate-gw,distance,active,disabled,comment,"
            "routing-table,check-gateway,scope,target-scope", (("dynamic", "false"),)),
    Section("routing_tables", "/routing/table", "name,fib,disabled,dynamic,comment"),
    Section("routing_rules", "/routing/rule", "src-address,dst-address,routing-mark,interface,action,table,disabled,"
            "comment,min-prefix"),
    Section("fw_mangle", "/ip/firewall/mangle",
            "chain,action,disabled,dynamic,in-interface,in-interface-list,out-interface,out-interface-list,"
            "src-address,src-address-list,dst-address,dst-address-list,dst-address-type,connection-mark,"
            "routing-mark,connection-state,new-connection-mark,new-routing-mark,new-packet-mark,passthrough,"
            "per-connection-classifier,protocol,dst-port,comment,bytes,packets,invalid"),
    # do kterých tabulek DHCP / PPPoE klient přidá výchozí trasu – zvlášť, starší v7 pole nezná a jinak by
    # přišly o celou sekci
    Section("dhcp_client_tables", "/ip/dhcp-client", "interface,default-route-tables,default-route-distance,check-gateway"),
    Section("pppoe_client", "/interface/pppoe-client",
            "name,interface,add-default-route,default-route-distance,use-peer-dns,disabled,running,comment"),
    Section("pppoe_client_tables", "/interface/pppoe-client", "name,default-route-tables"),
    # tunely WireGuard pro scénář G (bez klíčů – jen jméno a port)
    Section("wg", "/interface/wireguard", "name,listen-port,mtu,public-key,disabled,running,comment"),
    # klienti VPN (peers): jen veřejné údaje a stav – předsdílený klíč se nečte
    Section("wg_peers", "/interface/wireguard/peers", "interface,public-key,allowed-address,current-endpoint-address,"
            "current-endpoint-port,last-handshake,rx,tx,disabled,comment,persistent-keepalive"),
    # Netwatch bez .proplist (pole se liší podle typu sondy a verze); zdroj skriptů se neukládá – může v něm
    # být token nebo heslo. Zůstane jen, čeho se skript týká (`_netwatch_scripts`).
    Section("netwatch", "/tool/netwatch"),
    Section("capsman_caps", "/interface/wifi/capsman/remote-cap"),
    # řízený režim (F5b): rádia, stav CAPsMANu / CAP a provisioning (bez hesel)
    Section("wifi_radios", "/interface/wifi/radio", "interface,radio-mac,bands,cap"),
    Section("wifi_capsman", "/interface/wifi/capsman"),
    Section("wifi_cap", "/interface/wifi/cap"),
    # jen jména a komentáře skriptů (otisk tabulky mtc-wifi-vlan), nikdy zdroj
    Section("scripts", "/system/script", "name,comment"),
    Section("wifi_prov", "/interface/wifi/provisioning",
            "radio-mac,action,master-configuration,slave-configurations,comment,disabled"),
    Section("capsman_caps_legacy", "/caps-man/remote-cap"),
]

# rozhraní, pro která má smysl ukládat čítače (dynamická PPP serverová rozhraní ne)
_SKIP_TYPES = {"pppoe-in", "sstp-in", "l2tp-in", "ovpn-in", "pptp-in", "loopback"}

# klíče, které nikdy nesmí do DB (pojistka, kdyby je RouterOS přidal do výpisu)
_FORBIDDEN_KEYS = {"password", "passphrase", "secret", "private-key", "psk", "authentication-key",
                   "pre-shared-key", "wps"}


def _scrub(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _scrub(v) for k, v in obj.items() if not any(f in k.lower() for f in _FORBIDDEN_KEYS)}
    if isinstance(obj, list):
        return [_scrub(x) for x in obj]
    return obj


def collect(api: RosApi, full: bool = True) -> tuple[dict[str, Any], list[str]]:
    """Načte sekce inventury. Vrací (data, chyby). Chyba pinningu/přihlášení se vyhazuje hned – nemá smysl zkoušet
    další sekce. `full=False` vynechá sekce `SLOW` (v databázi zůstane jejich poslední stav)."""
    data: dict[str, Any] = {}
    errors: list[str] = []
    try:
        _collect_into(api, data, errors, full)
    finally:
        close = getattr(api, "close", None)
        if close:
            close()
    resolve_neighbor_ports(data)
    return data, errors


def _fetch(api: RosApi, data: dict[str, Any], errors: list[str], name: str, method: str, path: str,
           params: dict | None = None, body: dict | None = None) -> None:
    try:
        if method == "GET":
            data[name] = _scrub(api.request("GET", path, params=params))
        else:
            data[name] = _scrub(api.request(method, path, body))
    except PinMismatch:
        raise
    except RosApiError as e:
        if e.status in (401, 403):
            raise
        if e.status in (400, 404, 406) or e.status is None and "no such" in str(e):
            return  # menu na tomto zařízení neexistuje
        if e.status is None:
            # síťová chyba (timeout, spojení odmítnuto): další sekce by čekaly stejně – konec
            raise
        errors.append(f"{name}: {e}")


# stav linek: monitor je příkaz (POST), "once" = jedno měření, nic nemění
MONITOR_PROPS = "name,status,rate,full-duplex,auto-negotiation,sfp-module-present,sfp-rx-power,sfp-tx-power"
POE_PROPS = "name,poe-out-status,poe-out-voltage,poe-out-current,poe-out-power"


# Čeho se týká skript Netwatch (podle příkazů v něm). Zdroj skriptu do databáze nejde.
_SCRIPT_TOUCHES = (
    ("route", re.compile(r"/(ip[ /]route|routing)\b", re.I)),
    ("flush", re.compile(r"firewall[ /]connection.*\bremove\b|\bremove\b.*firewall[ /]connection", re.I | re.S)),
    ("interface", re.compile(r"/interface\b.*\b(disable|enable)\b", re.I | re.S)),
    ("firewall", re.compile(r"/ip[ /]firewall[ /](mangle|nat|filter)\b", re.I)),
    ("notify", re.compile(r"/tool[ /](fetch|e-mail)\b", re.I)),
    ("log", re.compile(r":log\b", re.I)),
    ("script", re.compile(r"/system[ /]script[ /]run\b|\[/system[ /]script\b", re.I)),
)


def _netwatch_scripts(rows: Any) -> Any:
    """Skripty Netwatch nahradí seznamem toho, čeho se týkají ({"up": ["route", "log"], …})."""
    if not isinstance(rows, list):
        return rows
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        r = dict(r)
        touch = {}
        for key in [k for k in r if k.endswith("-script")]:
            src = str(r.pop(key) or "")
            if src.strip():
                touch[key[:-7]] = [n for n, rx in _SCRIPT_TOUCHES if rx.search(src)] or ["other"]
        r["scripts"] = touch
        out.append(r)
    return out


def _collect_into(api: RosApi, data: dict[str, Any], errors: list[str], full: bool = True) -> None:
    for s in SECTIONS:
        if not full and s.name in SLOW:
            continue
        params = dict(s.query)
        if s.proplist:
            params[".proplist"] = s.proplist
        _fetch(api, data, errors, s.name, "GET", s.path, params=params or None)
        if s.name == "netwatch" and s.name in data:
            data[s.name] = _netwatch_scripts(data[s.name])
        if s.name == "dhcp_client" and isinstance(data.get(s.name), list):
            # skript DHCP klienta se neukládá (může v něm být heslo) – jen jestli nějaký je (scénáře linek ho nepřepíšou)
            data[s.name] = [dict({k: v for k, v in r.items() if k != "script"},
                                 has_script=bool(str(r.get("script") or "").strip()) and "mtc-wan" not in str(r.get("script")),
                                 mtc_script="mtc-wan" in str(r.get("script") or ""))
                            for r in data[s.name] if isinstance(r, dict)]
    eth = [e for e in data.get("ethernet") or [] if isinstance(e, dict) and e.get("name")]
    names = [str(e["name"]) for e in eth]
    if names:
        _fetch(api, data, errors, "ethernet_monitor", "POST", "/interface/ethernet/monitor",
               body={"numbers": ",".join(names), "once": "true", ".proplist": MONITOR_PROPS})
    w60 = [str(w["name"]) for w in data.get("wgig") or [] if isinstance(w, dict) and w.get("name")
           and str(w.get("disabled")).lower() not in ("true", "yes")]
    if w60:
        # stav 60GHz spoje (protistrana, RSSI, MCS, chybovost) – jen čtení, selhání není chyba inventury
        mon: list[dict] = []
        for n in w60[:8]:
            try:
                r = api.request("POST", "/interface/w60g/monitor", {"numbers": n, "once": ""})
                if isinstance(r, list) and r and isinstance(r[0], dict):
                    mon.append({**r[0], "name": n})
            except PinMismatch:
                raise
            except RosApiError as e:
                if e.status in (401, 403):
                    raise
        data["wgig_monitor"] = mon
    if names:
        # chybové čítače portů podle druhu – zvlášť od `ethernet`, ať měnící se čísla nehýbou otiskem konfigurace.
        # Které čítače čip vede, se liší; selhání není chyba inventury (zůstane souhrn rx/tx-error z /interface).
        try:
            st = api.request("GET", "/interface/ethernet", params={".proplist": porthealth.STATS_PROPS})
            if isinstance(st, list):
                data["ethernet_stats"] = [e for e in st if isinstance(e, dict)]
        except PinMismatch:
            raise
        except RosApiError as e:
            if e.status in (401, 403) or e.status is None and "no such" not in str(e):
                raise
    # SNMP komunita je fakticky heslo: do DB jen to, zda je výchozí "public"
    try:
        comms = api.request("GET", "/snmp/community", params={".proplist": "name,addresses,disabled"})
        if isinstance(comms, list):
            data["snmp_communities"] = [
                {"is_public": str(c.get("name")) == "public", "disabled": c.get("disabled"),
                 "open": str(c.get("addresses") or "0.0.0.0/0") in ("0.0.0.0/0", "::/0", "")}
                for c in comms if isinstance(c, dict)]
    except PinMismatch:
        raise
    except RosApiError as e:
        if e.status in (401, 403):
            raise
    # Historie změn (/system/history): kdo a kdy co změnil. Je jen v paměti zařízení a restartem se maže, proto se
    # čte pokaždé. Do inventury se neukládá – při uložení z ní vzniknou záznamy změn (changelog.record).
    _fetch(api, data, [], "history", "GET", "/system/history", params={".proplist": ".id,action,by,time,redo,undo"})
    if isinstance(data.get("history"), list):
        me = getattr(api, "user", None)
        data["history"] = {"rows": data["history"], "api_user": me if isinstance(me, str) else None}
    else:
        data.pop("history", None)
    stp = [str(b["name"]) for b in data.get("bridges") or []
           if isinstance(b, dict) and b.get("name") and b.get("protocol-mode") not in (None, "", "none")
           and b.get("disabled") != "true"]
    if stp:
        _fetch(api, data, errors, "stp_bridges", "POST", "/interface/bridge/monitor",
               body={"numbers": ",".join(stp), "once": "true"})
        rows = data.get("stp_bridges")
        if isinstance(rows, dict):
            rows = data["stp_bridges"] = [rows]
        # výstup monitoru nemusí obsahovat jméno – odpovídá pořadí v "numbers"
        if isinstance(rows, list) and len(rows) == len(stp):
            for name, r in zip(stp, rows):
                if isinstance(r, dict):
                    r.setdefault("name", name)
    # Počítadla změn topologie po portech (kterým portem změny přicházejí) – jen při plné inventuře. Příkaz nemusí
    # na starší verzi existovat a přehled se bez něj obejde, proto se jeho chyba nezapisuje.
    ids = [(str(p[".id"]), str(p["interface"])) for p in data.get("stp_ports") or []
           if isinstance(p, dict) and p.get(".id") and p.get("interface") and str(p.get("bridge")) in stp
           and p.get("disabled") != "true" and p.get("inactive") != "true"]
    if full and ids:
        _fetch(api, data, [], "stp_port_monitor", "POST", "/interface/bridge/port/monitor",
               body={"numbers": ",".join(i for i, _ in ids), "once": "true"})
        rows = data.pop("stp_port_monitor", None)
        if isinstance(rows, dict):
            rows = [rows]
        if isinstance(rows, list) and len(rows) == len(ids):
            data["stp_port_monitor"] = [
                {"interface": str(r.get("interface") or name),
                 **{k: r[k] for k in ("topology-changes", "last-topology-change", "forward-transitions", "discard-transitions") if k in r}}
                for (_, name), r in zip(ids, rows) if isinstance(r, dict)]
    # skutečný kanál rádií (konfigurace bývá „auto“): /interface/wifi/monitor once
    radios = [str(w["name"]) for w in data.get("wifi") or []
              if isinstance(w, dict) and w.get("name") and w.get("disabled") != "true"]
    if radios:
        _fetch(api, data, errors, "wifi_monitor", "POST", "/interface/wifi/monitor",
               body={"numbers": ",".join(radios), "once": "true"})
        rows = data.get("wifi_monitor")
        if isinstance(rows, dict):
            rows = data["wifi_monitor"] = [rows]
        if isinstance(rows, list) and len(rows) == len(radios):
            for name, r in zip(radios, rows):
                if isinstance(r, dict):
                    r.setdefault("name", name)
    poe = [str(e["name"]) for e in eth if e.get("poe-out") not in (None, "", "off")]
    if poe:
        _fetch(api, data, errors, "poe_monitor", "POST", "/interface/ethernet/poe/monitor",
               body={"numbers": ",".join(poe), "once": "true", ".proplist": POE_PROPS})


def basis_sha(data: dict[str, Any], sections: list[str]) -> str:
    """Otisk vybraných sekcí – plán změn vzniká z konkrétního stavu."""
    blob = json.dumps({k: data.get(k) for k in sorted(sections)}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def _int(v: Any) -> int | None:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return None


def interface_samples(data: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for i in data.get("interfaces") or []:
        if not isinstance(i, dict) or i.get("type") in _SKIP_TYPES or i.get("dynamic") == "true":
            continue
        name = str(i.get("name", ""))[:100]
        if not name or name.startswith("<"):
            continue
        out.append({
            "name": name,
            "running": i.get("running") == "true",
            "rx_bytes": _int(i.get("rx-byte")), "tx_bytes": _int(i.get("tx-byte")),
            "rx_errors": _int(i.get("rx-error")), "tx_errors": _int(i.get("tx-error")),
            "rx_drops": _int(i.get("rx-drop")), "tx_drops": _int(i.get("tx-drop")),
            "link_downs": _int(i.get("link-downs")),
        })
    return out


def insert_samples(tx: Any, tenant_id: Any, device_id: Any, samples: list[dict[str, Any]]) -> None:
    """Vzorky počítadel rozhraní – z inventury i ze samostatného čtení provozu (polling.store_traffic)."""
    for smp in samples:
        tx.execute(
            """INSERT INTO interface_sample (tenant_id, device_id, name, running, rx_bytes, tx_bytes,
                   rx_errors, tx_errors, rx_drops, tx_drops, link_downs)
               VALUES (%(t)s, %(d)s, %(name)s, %(running)s, %(rx_bytes)s, %(tx_bytes)s,
                   %(rx_errors)s, %(tx_errors)s, %(rx_drops)s, %(tx_drops)s, %(link_downs)s)""",
            dict(smp, t=str(tenant_id), d=str(device_id)),
        )


def store(db: Database, tenant_id: Any, device_id: Any, data: dict[str, Any], errors: list[str], full: bool = True) -> None:
    """Uloží inventuru. Částečná (`full=False`) přepíše jen sekce, které přinesla; chyby pomalých sekcí z poslední
    plné inventury přitom zůstávají zapsané."""
    import time

    from . import porthistory, stp
    from .hardening import audit as hardening_audit
    from .health import dhcp_pools

    if "dhcp_servers" in data:
        # odvozené při uložení: alerty pak nemusí každou minutu číst všechny leases
        data = dict(data, dhcp_usage=dhcp_pools(data))
    if "ip_services" in data:
        data = dict(data, hardening=hardening_audit(data))
    if all(k in data for k in ("bridges", "bridge_ports", "bridge_vlans", "interfaces")):
        # rozpory v nastavení VLAN (pvid proti tabulce VLAN…) – odvozené při uložení, alerty čtou jen tuhle sekci
        from .analysis import vlan_conflicts

        data = dict(data, vlan_check=vlan_conflicts(data))
    with tenant_scope(db, tenant_id) as tx:
        if isinstance(data.get("resource"), dict):
            # Zátěž procesoru přečtená při inventuře je zkreslená samotnou inventurou (na slabém zařízení výrazně).
            # Zařízení ji posílá samo každou minutu při ohlášení, změřenou před odesláním – ta má přednost.
            ci = tx.fetchone("""SELECT last_status->>'cpu' AS cpu FROM device WHERE id = %(d)s
                                AND last_checkin_at > now() - make_interval(mins => 3)""", {"d": str(device_id)})
            if ci and str(ci["cpu"] or "").isdigit():
                res = dict(data["resource"])
                res["cpu-load-inventory"], res["cpu-load"] = res.get("cpu-load"), str(int(ci["cpu"]))
                data = dict(data, resource=res)
        if not full:
            old = tx.fetchone("SELECT inventory_error FROM device WHERE id = %(d)s", {"d": str(device_id)})
            keep = [e for e in str((old or {}).get("inventory_error") or "").split("; ") if e.split(":", 1)[0] in SLOW]
            errors = list(errors) + [e for e in keep if e not in errors]
        if "history" in data:
            from . import changelog

            data = dict(data)
            hist = data.pop("history")
            data["history_cursor"] = changelog.record(
                tx, tenant_id, device_id, hist.get("rows"), data.get("clock"),
                load(tx, device_id, ["history_cursor"]).get("history_cursor"), time.time(), hist.get("api_user"))
        if "stp_bridges" in data:
            # změny topologie STP: přírůstek počítadla proti předchozí inventuře
            data = dict(data, stp_health=stp.health(load(tx, device_id, ["stp_health"]).get("stp_health"), data, time.time()))
        # chybové čítače portů: přírůstek proti předchozí inventuře (před přepsáním)
        porthealth.record(tx, tenant_id, device_id, data)
        if "interfaces" in data:
            # historie portů: porovnání s předchozí inventurou (před přepsáním)
            porthistory.record(tx, tenant_id, device_id, load(tx, device_id, porthistory.KEEP_SECTIONS), data)
        for section, value in data.items():
            tx.execute(
                """INSERT INTO device_inventory (tenant_id, device_id, section, data)
                   VALUES (%(t)s, %(d)s, %(s)s, %(v)s)
                   ON CONFLICT (device_id, section) DO UPDATE SET data = EXCLUDED.data, collected_at = now()""",
                {"t": str(tenant_id), "d": str(device_id), "s": section,
                 "v": value if isinstance(value, (dict, list)) else {"value": value}},
            )
        insert_samples(tx, tenant_id, device_id, interface_samples(data))
        if "wifi_clients" in data or "wireless_clients" in data:
            # vzorky klientů pro Wi-Fi časovou osu (AP, signál, rychlost)
            from .wifidiag import record_samples

            site = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": str(device_id)})
            record_samples(tx, tenant_id, (site or {}).get("site_id"), device_id, data)
        # naše výchozí konfigurace (značka v bridgi) = zařízení je řízené od adopce, bez převzetí resetem
        from .defaults import role_from_inventory

        prof = role_from_inventory(data)
        if prof:
            row = tx.fetchone("""UPDATE device SET managed_at = now() WHERE id = %(d)s AND managed_at IS NULL
                                 AND state = 'adopted' RETURNING id""", {"d": str(device_id)})
            if row:
                from .services import audit

                audit(tx, "device.managed_default", tenant_id=tenant_id, target=f"device:{device_id}",
                      after={"profile": prof})
        ident = (data.get("identity") or {}).get("name") if isinstance(data.get("identity"), dict) else None
        res = data.get("resource") if isinstance(data.get("resource"), dict) else {}
        tx.execute(
            """UPDATE device SET inventory_at = now(), inventory_error = %(e)s,
                   inventory_full_at = CASE WHEN %(full)s THEN now() ELSE inventory_full_at END,
                   identity = coalesce(%(i)s, identity),
                   ros_version = coalesce(%(v)s, ros_version),
                   model = coalesce(%(m)s, model)
               WHERE id = %(d)s""",
            {"e": "; ".join(errors)[:1000] or None, "i": (str(ident)[:200] if ident else None),
             "v": (str(res.get("version"))[:50] if res.get("version") else None),
             "m": (str(res.get("board-name"))[:100] if res.get("board-name") else None), "d": str(device_id), "full": full},
        )


def store_error(db: Database, tenant_id: Any, device_id: Any, error: str) -> None:
    with tenant_scope(db, tenant_id) as tx:
        tx.execute("UPDATE device SET inventory_at = now(), inventory_error = %(e)s WHERE id = %(d)s",
                   {"e": error[:1000], "d": str(device_id)})


# sekce, podle kterých se soused hlášený na VLAN rozhraní dohledá na fyzický port
NEIGHBOR_HELP = ("bridge_hosts", "ethernet", "interfaces")
_PHYS_TYPES = ("ether", "wlan", "wifi", "bond", "sfp", "qsfp", "combo")


def resolve_neighbor_ports(inv: dict[str, Any]) -> None:
    """Soused hlášený na VLAN rozhraní nebo bridgi (`93-bridge`, `vlan10`, `bridge`) → fyzický port.

    Při VLAN filtrování na bridgi přijde MNDP/LLDP přes rozhraní VLAN a RouterOS pak v sousedech neuvede
    port, ale jméno VLAN rozhraní. Port se dohledá podle MAC souseda v tabulce bridge hostů, jinak podle
    jiného záznamu téhož souseda. Výsledek se zapíše jako `<port>,<původní rozhraní>` – tvar, který
    RouterOS sám používá (`ether3,bridge`), takže mu rozumí vše, co sousedy čte. Duplicitní záznamy
    (týž soused na témž portu přes víc VLAN) se sloučí."""
    nb = inv.get("neighbors")
    if not isinstance(nb, list):
        return
    phys = {str(e.get("name")) for e in inv.get("ethernet") or [] if isinstance(e, dict) and e.get("name")}
    for i in inv.get("interfaces") or []:
        if isinstance(i, dict) and i.get("name") and str(i.get("type") or "").startswith(_PHYS_TYPES):
            phys.add(str(i["name"]))
    hosts: dict[str, str] = {}
    for h in inv.get("bridge_hosts") or []:
        if not isinstance(h, dict) or str(h.get("local")) in ("true", "True"):
            continue
        port = str(h.get("on-interface") or "")
        if port and (not phys or port in phys):
            hosts.setdefault(str(h.get("mac-address") or "").upper(), port)

    def parts(n: dict) -> list[str]:
        return [x for x in re.split(r"[,/]", str(n.get("interface") or "")) if x]

    def is_phys(x: str) -> bool:
        return x in phys or (not phys and x.startswith(_PHYS_TYPES))

    known: dict[str, str] = {}           # MAC / identita → port z řádků, které fyzický port mají
    for n in nb:
        if isinstance(n, dict):
            port = next((x for x in parts(n) if is_phys(x)), None)
            if port:
                for k in (str(n.get("mac-address") or "").upper(), "id:" + str(n.get("identity") or "")):
                    if k not in ("", "id:"):
                        known.setdefault(k, port)
    out: list[Any] = []
    seen: set[tuple] = set()
    for n in nb:
        if not isinstance(n, dict):
            out.append(n)
            continue
        ps = parts(n)
        port = next((x for x in ps if is_phys(x)), None)
        if not port and ps:
            mac = str(n.get("mac-address") or "").upper()
            port = hosts.get(mac) or known.get(mac) or known.get("id:" + str(n.get("identity") or ""))
            if port:
                n = {**n, "interface": ",".join([port] + ps), "via": ps[0]}
        key = (port or ",".join(ps), str(n.get("mac-address") or "").upper() or str(n.get("identity") or ""),
               str(n.get("discovered-by") or "") if not port else "")
        if port and key in seen:
            continue
        seen.add(key)
        out.append(n)
    inv["neighbors"] = out


def load(tx, device_id: Any, sections: list[str] | None = None) -> dict[str, Any]:
    if sections:
        want = list(sections)
        if "neighbors" in want:
            want += [x for x in NEIGHBOR_HELP if x not in want]
        rows = tx.fetchall("""SELECT section, data FROM device_inventory WHERE device_id = %(d)s
                              AND section IN (SELECT jsonb_array_elements_text(%(s)s))""",
                           {"d": str(device_id), "s": want})
    else:
        rows = tx.fetchall("SELECT section, data FROM device_inventory WHERE device_id = %(d)s",
                           {"d": str(device_id)})
    inv = {r["section"]: r["data"] for r in rows}
    resolve_neighbor_ports(inv)
    if sections:
        inv = {k: v for k, v in inv.items() if k in sections}
    return inv


ROLLUP_SQL = """
WITH s AS (
  SELECT tenant_id, device_id, name, at,
         rx_bytes - lag(rx_bytes) OVER w AS drx, tx_bytes - lag(tx_bytes) OVER w AS dtx,
         rx_errors - lag(rx_errors) OVER w AS derx, tx_errors - lag(tx_errors) OVER w AS detx,
         rx_drops - lag(rx_drops) OVER w AS ddrx, tx_drops - lag(tx_drops) OVER w AS ddtx,
         link_downs - lag(link_downs) OVER w AS dld,
         extract(epoch FROM at - lag(at) OVER w) AS secs
  FROM interface_sample
  WHERE at >= %(start)s::timestamptz - interval '20 minutes' AND at < %(stop)s::timestamptz
  WINDOW w AS (PARTITION BY device_id, name ORDER BY at)
)
INSERT INTO interface_hourly (tenant_id, device_id, hour, name, rx_bps_avg, tx_bps_avg,
                              rx_bps_max, tx_bps_max, rx_errors, tx_errors, rx_drops, tx_drops,
                              link_downs, samples)
SELECT tenant_id, device_id, date_trunc('hour', at), name,
       avg(drx * 8 / secs) FILTER (WHERE drx >= 0 AND secs > 0)::bigint,
       avg(dtx * 8 / secs) FILTER (WHERE dtx >= 0 AND secs > 0)::bigint,
       max(drx * 8 / secs) FILTER (WHERE drx >= 0 AND secs > 0)::bigint,
       max(dtx * 8 / secs) FILTER (WHERE dtx >= 0 AND secs > 0)::bigint,
       sum(greatest(derx, 0)), sum(greatest(detx, 0)),
       sum(greatest(ddrx, 0)), sum(greatest(ddtx, 0)), sum(greatest(dld, 0)),
       count(*)
FROM s
WHERE at >= %(start)s::timestamptz AND secs IS NOT NULL AND secs < 3600
GROUP BY tenant_id, device_id, date_trunc('hour', at), name
ON CONFLICT (device_id, name, hour) DO UPDATE SET
  rx_bps_avg = EXCLUDED.rx_bps_avg, tx_bps_avg = EXCLUDED.tx_bps_avg,
  rx_bps_max = EXCLUDED.rx_bps_max, tx_bps_max = EXCLUDED.tx_bps_max,
  rx_errors = EXCLUDED.rx_errors, tx_errors = EXCLUDED.tx_errors,
  rx_drops = EXCLUDED.rx_drops, tx_drops = EXCLUDED.tx_drops,
  link_downs = EXCLUDED.link_downs, samples = EXCLUDED.samples
"""


def rollup(db: Database, hours_back: int = 3) -> int:
    """Přepočítá hodinové agregace za posledních `hours_back` hodin (idempotentní)."""
    with operator_scope(db) as tx:
        r = tx.fetchone("SELECT date_trunc('hour', now()) AS stop")
        stop = r["stop"]
        start = tx.fetchone("SELECT %(s)s::timestamptz - make_interval(hours => %(h)s) AS start",
                            {"s": stop, "h": hours_back})["start"]
        # i rozpracovaná aktuální hodina, ať je graf čerstvý
        return tx.execute(ROLLUP_SQL, {"start": start, "stop": stop + _HOUR})


def retention(db: Database, sample_days: int = 14, hourly_days: int = 400, backup_days: int = 400,
              event_days: int = 90) -> None:
    with operator_scope(db) as tx:
        tx.execute("DELETE FROM interface_sample WHERE at < now() - make_interval(days => %(d)s)", {"d": sample_days})
        tx.execute("DELETE FROM interface_hourly WHERE hour < now() - make_interval(days => %(d)s)", {"d": hourly_days})
        tx.execute("DELETE FROM device_hourly WHERE hour < now() - make_interval(days => %(d)s)", {"d": hourly_days})
        from . import wlink

        wlink.retention(tx)
        tx.execute("DELETE FROM port_error_hourly WHERE hour < now() - make_interval(days => %(d)s)", {"d": hourly_days})
        tx.execute("DELETE FROM port_event WHERE at < now() - make_interval(days => %(d)s)", {"d": event_days})
        # verze záloh zařízení promazává devbackup.prune podle pravidel zákazníka (při každé záloze);
        # tady jen pojistka pro zařízení, která se už nezálohují: nic staršího než `backup_days`, nejnovější zůstává
        tx.execute(
            """DELETE FROM device_backup b WHERE taken_at < now() - make_interval(days => %(d)s)
               AND id <> (SELECT max(id) FROM device_backup x WHERE x.device_id = b.device_id)""",
            {"d": max(backup_days, 3700)})

