"""Device inventory via REST (read-only) and interface metrics.

Only what is needed for the overview, VLAN/NTP analysis and topology is collected.
No section may contain passwords (users, PPP secrets, wifi keys are not read). A missing menu (e.g.
/system/routerboard on CHR) is skipped.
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
    # REST filter (?field=value) – e.g. only the default route, not the whole BGP table
    query: tuple[tuple[str, str], ...] = ()


# Sections that change only by an admin's intervention (service settings, users, firewall, packages…). They are read only in a full
# inventory – once per SLOW_EVERY_MIN and right after a configuration change via the controller. The others (state, ports, clients,
# MAC address table) go in every inventory. Reason: every REST query costs a weak device (CRS1xx, hAP lite)
# a noticeable piece of CPU, and 66 queries every five minutes are visible on a 400MHz core.
SLOW_EVERY_MIN = 60
SLOW = frozenset({
    "routerboard", "packages", "update", "switch", "mlag", "switch_rules", "bridge_filters", "ntp_server",
    "dhcp_options", "dhcp_networks", "ip_pools", "dhcp_relays", "dhcp_alerts", "ip_services", "users", "mac_server",
    "mac_winbox", "neighbor_discovery", "dns", "snmp", "socks", "proxy", "bw_server", "romon", "device_mode", "upnp", "smb", "ssh",
    "fw_filter", "fw_nat", "fw_admin", "fw_addrlists", "if_lists", "if_list_members", "scripts", "wifi_prov",
    "wifi_capsman", "wifi_cap", "bridge_cost", "routes_static", "routing_tables", "routing_rules", "fw_mangle",
    "dhcp_client_tables", "pppoe_client_tables", "dns_static", "ipsix_pools", "ipsix_routes", "ipsix_settings", "ipsix_nd",
    "ipsix_fw_filter", "ipsec_peers", "ipsec_peer_addr", "certificates"})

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
    # PoE watchdog (power-cycle on ping loss) – the setting is in the poe submenu
    Section("poe", "/interface/ethernet/poe",
            "name,poe-out,power-cycle-ping-enabled,power-cycle-ping-address,power-cycle-ping-timeout,power-cycle-interval"),
    Section("bonds", "/interface/bonding",
            "name,slaves,mode,transmit-hash-policy,lacp-rate,mlag-id,disabled,running,comment"),
    Section("mlag", "/interface/bridge/mlag"),
    # port lock: controller rules (comment mtc-lock) in the switch ACL and the bridge filter
    Section("switch_rules", "/interface/ethernet/switch/rule",
            "switch,ports,src-mac-address,new-dst-ports,disabled,comment"),
    Section("bridge_filters", "/interface/bridge/filter",
            "chain,in-interface,src-mac-address,action,disabled,comment"),
    Section("bridges", "/interface/bridge",
            "name,vlan-filtering,protocol-mode,pvid,frame-types,ingress-filtering,disabled,comment,priority,"
            "dhcp-snooping,add-dhcp-option82,igmp-snooping,mtu,mlag-peer-port,mlag-priority,region-name,region-revision"),
    # port cost method (short/long, RouterOS 7.13+) – separately, so older versions do not lose the whole `bridges`
    # section because of an unknown field; it must be the same on all site switches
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
    # DHCP alert = detection of foreign DHCP servers (unknown-server)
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
    # wifi radios and CAPsMAN (without .proplist – flat keys "configuration.ssid" etc.;
    # secrets are removed by _scrub)
    Section("wifi", "/interface/wifi"),
    # 60 GHz (Wireless Wire, LHG 60…): its own driver; the peer is given only by the monitor (see _collect_into)
    # (a section name may consist only of letters and underscores – hence "wgig", not "w60g")
    Section("wgig", "/interface/w60g", "name,mac-address,mode,disabled,frequency,ssid"),
    Section("wireless", "/interface/wireless",
            "name,mac-address,ssid,mode,band,frequency,channel-width,running,disabled,master-interface,"
            "interface-type,comment"),
    # STP port state separately (changes often – must not go into bridge_ports, from which the plan basis is computed)
    Section("stp_ports", "/interface/bridge/port",
            ".id,interface,bridge,role,edge-port,point-to-point-port,forwarding,learning,root-path-cost,"
            "designated-bridge,path-cost,inactive,disabled"),
    # security audit (hardening.py) – settings only, no secrets
    Section("ip_services", "/ip/service", "name,port,disabled,address,certificate"),
    Section("users", "/user", "name,group,disabled,address"),
    Section("mac_server", "/tool/mac-server", "allowed-interface-list"),
    Section("mac_winbox", "/tool/mac-server/mac-winbox", "allowed-interface-list"),
    Section("neighbor_discovery", "/ip/neighbor/discovery-settings", "discover-interface-list,protocol"),
    Section("dns", "/ip/dns", "allow-remote-requests,servers,dynamic-servers"),
    # IP Cloud (the gateway DDNS name for VPN, the public address by the MikroTik cloud – a difference against the link = CGNAT)
    Section("cloud", "/ip/cloud", "ddns-enabled,dns-name,public-address,status"),
    # gateway IPv6 (ipv6gw.py): prefix from the provider, network addresses, IPv6 firewall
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
    # static DNS records (mtc-dns are managed by the controller, the others only shown)
    Section("dns_static", "/ip/dns/static", "name,type,address,cname,disabled,dynamic,comment"),
    Section("snmp", "/snmp", "enabled"),
    Section("socks", "/ip/socks", "enabled"),
    Section("proxy", "/ip/proxy", "enabled"),
    Section("bw_server", "/tool/bandwidth-server", "enabled,authenticate"),
    Section("romon", "/tool/romon", "enabled"),
    # device-mode (7.13+): what RouterOS forbids on the device; flagged = RouterOS marked the device as suspicious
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
    # managed gateway: who may manage the router (address-list mtc-admin from fwmatrix)
    Section("fw_admin", "/ip/firewall/address-list", "list,address,dynamic,disabled", (("list", "mtc-admin"),)),
    # manually kept address lists: the zone matrix recognizes by them which zones a rule concerns (dynamic ones are not read)
    Section("fw_addrlists", "/ip/firewall/address-list", "list,address,disabled", (("dynamic", "false"),)),
    Section("if_lists", "/interface/list", "name,builtin,include,exclude,comment"),
    Section("if_list_members", "/interface/list/member", "list,interface,disabled,dynamic"),
    # WAN: default routes (only 0.0.0.0/0) and the DHCP client – for the Infrastructure view
    Section("routes_default", "/ip/route", "dst-address,gateway,immediate-gw,distance,active,disabled,comment,routing-table,"
            "check-gateway,scope,target-scope,dynamic", (("dst-address", "0.0.0.0/0"),)),
    Section("dhcp_client", "/ip/dhcp-client",
            "interface,address,gateway,dhcp-server,status,disabled,add-default-route,use-peer-dns,comment,script"),
    # Links and routing (wanconf.py) – read-only. Static routes (recursive link monitoring, routes in tables),
    # tables and rules (routing networks via another link), mangle (marks for routing and load balancing).
    # Dynamic routes (connected networks, BGP, OSPF) are not read – there can be thousands of them.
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
    # which tables the DHCP / PPPoE client adds the default route to – separately, older v7 do not know the field and would otherwise
    # lose the whole section
    Section("dhcp_client_tables", "/ip/dhcp-client", "interface,default-route-tables,default-route-distance,check-gateway"),
    Section("pppoe_client", "/interface/pppoe-client",
            "name,interface,add-default-route,default-route-distance,use-peer-dns,disabled,running,comment"),
    Section("pppoe_client_tables", "/interface/pppoe-client", "name,default-route-tables"),
    # WireGuard tunnels for scenario G (without keys – only name and port)
    Section("wg", "/interface/wireguard", "name,listen-port,mtu,public-key,disabled,running,comment"),
    # VPN clients (peers): only public data and state – the preshared key is not read
    Section("wg_peers", "/interface/wireguard/peers", "interface,public-key,allowed-address,current-endpoint-address,"
            "current-endpoint-port,last-handshake,rx,tx,disabled,comment,persistent-keepalive"),
    # IPsec (ipsec.py): peers and policies of the tunnels, active peers, certificates – never secrets or SA keys
    # (installed-sa is not read: it lists auth-key / enc-key). current-address separately – older v7 may not know it.
    Section("ipsec_peers", "/ip/ipsec/peer", "name,address,exchange-mode,passive,profile,disabled,dynamic,comment"),
    Section("ipsec_peer_addr", "/ip/ipsec/peer", "name,current-address"),
    Section("ipsec_policies", "/ip/ipsec/policy", "peer,src-address,dst-address,level,ph2-state,active,invalid,disabled,"
            "dynamic,comment"),
    Section("ipsec_active", "/ip/ipsec/active-peers", "remote-address,local-address,state,side,uptime,ph2-total,rx-bytes,"
            "tx-bytes"),
    Section("certificates", "/certificate", "name,common-name,issuer,invalid-after,fingerprint,trusted"),
    # Netwatch without .proplist (fields differ by probe type and version); the script source is not stored – it may contain
    # a token or a password. Only what the script concerns remains (`_netwatch_scripts`).
    Section("netwatch", "/tool/netwatch"),
    Section("capsman_caps", "/interface/wifi/capsman/remote-cap"),
    # managed mode (F5b): radios, CAPsMAN / CAP state and provisioning (without passwords)
    Section("wifi_radios", "/interface/wifi/radio", "interface,radio-mac,bands,cap"),
    Section("wifi_capsman", "/interface/wifi/capsman"),
    Section("wifi_cap", "/interface/wifi/cap"),
    # only names and comments of scripts (fingerprint of the mtc-wifi-vlan table), never the source
    Section("scripts", "/system/script", "name,comment"),
    Section("wifi_prov", "/interface/wifi/provisioning",
            "radio-mac,action,master-configuration,slave-configurations,comment,disabled"),
    Section("capsman_caps_legacy", "/caps-man/remote-cap"),
]

# interfaces for which storing counters makes sense (not dynamic PPP server interfaces)
_SKIP_TYPES = {"pppoe-in", "sstp-in", "l2tp-in", "ovpn-in", "pptp-in", "loopback"}

# keys that must never get into the DB (a safeguard in case RouterOS adds them to the listing)
_FORBIDDEN_KEYS = {"password", "passphrase", "secret", "private-key", "psk", "authentication-key",
                   "pre-shared-key", "wps", "auth-key", "enc-key"}


def _scrub(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _scrub(v) for k, v in obj.items() if not any(f in k.lower() for f in _FORBIDDEN_KEYS)}
    if isinstance(obj, list):
        return [_scrub(x) for x in obj]
    return obj


def collect(api: RosApi, full: bool = True) -> tuple[dict[str, Any], list[str]]:
    """Reads the inventory sections. Returns (data, errors). A pinning/login error is raised right away – there is no point
    in trying further sections. `full=False` skips the `SLOW` sections (their last state stays in the database)."""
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
            return  # the menu does not exist on this device
        if e.status is None:
            # network error (timeout, connection refused): further sections would wait the same – stop
            raise
        errors.append(f"{name}: {e}")


# link state: monitor is a command (POST), "once" = one measurement, changes nothing
MONITOR_PROPS = "name,status,rate,full-duplex,auto-negotiation,sfp-module-present,sfp-rx-power,sfp-tx-power"
POE_PROPS = "name,poe-out-status,poe-out-voltage,poe-out-current,poe-out-power"


# What a Netwatch script concerns (by the commands in it). The script source does not go into the database.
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
    """Replaces Netwatch scripts with a list of what they concern ({"up": ["route", "log"], …})."""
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
            # the DHCP client script is not stored (it may contain a password) – only whether there is one (link scenarios do not overwrite it)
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
        # 60GHz link state (peer, RSSI, MCS, error rate) – read-only, a failure is not an inventory error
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
        # port error counters by kind – separately from `ethernet`, so changing numbers do not move the configuration fingerprint.
        # Which counters the chip keeps differs; a failure is not an inventory error (the rx/tx-error summary from /interface remains).
        try:
            st = api.request("GET", "/interface/ethernet", params={".proplist": porthealth.STATS_PROPS})
            if isinstance(st, list):
                data["ethernet_stats"] = [e for e in st if isinstance(e, dict)]
        except PinMismatch:
            raise
        except RosApiError as e:
            if e.status in (401, 403) or e.status is None and "no such" not in str(e):
                raise
    # the SNMP community is effectively a password: only whether it is the default "public" goes into the DB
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
    # Change history (/system/history): who changed what and when. It is only in the device memory and a restart clears it, so it is
    # read every time. It is not stored in the inventory – change records are created from it when storing (changelog.record).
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
        # the monitor output need not contain the name – it follows the order in "numbers"
        if isinstance(rows, list) and len(rows) == len(stp):
            for name, r in zip(stp, rows):
                if isinstance(r, dict):
                    r.setdefault("name", name)
    # Topology change counters per port (which port the changes come through) – only in a full inventory. The command may not
    # exist on an older version and the overview does without it, so its error is not recorded.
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
    # the real radio channel (the configuration is often "auto"): /interface/wifi/monitor once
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
    """Fingerprint of selected sections – a change plan is created from a concrete state."""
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
    """Interface counter samples – from the inventory and from separate traffic reads (polling.store_traffic)."""
    for smp in samples:
        tx.execute(
            """INSERT INTO interface_sample (tenant_id, device_id, name, running, rx_bytes, tx_bytes,
                   rx_errors, tx_errors, rx_drops, tx_drops, link_downs)
               VALUES (%(t)s, %(d)s, %(name)s, %(running)s, %(rx_bytes)s, %(tx_bytes)s,
                   %(rx_errors)s, %(tx_errors)s, %(rx_drops)s, %(tx_drops)s, %(link_downs)s)""",
            dict(smp, t=str(tenant_id), d=str(device_id)),
        )


def store(db: Database, tenant_id: Any, device_id: Any, data: dict[str, Any], errors: list[str], full: bool = True) -> None:
    """Stores the inventory. A partial one (`full=False`) overwrites only the sections it brought; errors of slow sections
    from the last full inventory stay recorded."""
    import time

    from . import porthistory, stp
    from .hardening import audit as hardening_audit
    from .health import dhcp_pools

    if "dhcp_servers" in data:
        # derived at storing: alerts then do not have to read all leases every minute
        data = dict(data, dhcp_usage=dhcp_pools(data))
    if "ip_services" in data:
        data = dict(data, hardening=hardening_audit(data))
    if all(k in data for k in ("bridges", "bridge_ports", "bridge_vlans", "interfaces")):
        # VLAN setting conflicts (pvid against the VLAN table…) – derived at storing, alerts read only this section
        from .analysis import vlan_conflicts

        data = dict(data, vlan_check=vlan_conflicts(data))
    with tenant_scope(db, tenant_id) as tx:
        if isinstance(data.get("resource"), dict):
            # The CPU load read during the inventory is skewed by the inventory itself (significantly on a weak device).
            # The device sends it itself every minute in its report, measured before sending – that takes precedence.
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
            # STP topology changes: counter increment against the previous inventory
            data = dict(data, stp_health=stp.health(load(tx, device_id, ["stp_health"]).get("stp_health"), data, time.time()))
        # port error counters: increment against the previous inventory (before overwriting)
        porthealth.record(tx, tenant_id, device_id, data)
        if "interfaces" in data:
            # port history: comparison with the previous inventory (before overwriting)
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
            # client samples for the Wi-Fi timeline (AP, signal, rate)
            from .wifidiag import record_samples

            site = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": str(device_id)})
            record_samples(tx, tenant_id, (site or {}).get("site_id"), device_id, data)
        # our default configuration (mark in the bridge) = the device is managed since adoption, without a takeover by reset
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


# sections by which a neighbour reported on a VLAN interface is traced to a physical port
NEIGHBOR_HELP = ("bridge_hosts", "ethernet", "interfaces")
_PHYS_TYPES = ("ether", "wlan", "wifi", "bond", "sfp", "qsfp", "combo")


def resolve_neighbor_ports(inv: dict[str, Any]) -> None:
    """A neighbour reported on a VLAN interface or a bridge (`93-bridge`, `vlan10`, `bridge`) → physical port.

    With VLAN filtering on the bridge, MNDP/LLDP comes through the VLAN interface and RouterOS then lists not the port but
    the VLAN interface name among the neighbours. The port is traced by the neighbour's MAC in the bridge host table,
    otherwise by another record of the same neighbour. The result is written as `<port>,<original interface>` – a form
    RouterOS uses itself (`ether3,bridge`), so everything that reads neighbours understands it. Duplicate records (the
    same neighbour on the same port via several VLANs) are merged."""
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

    known: dict[str, str] = {}           # MAC / identity → port from rows that have a physical port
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
    """Recomputes hourly aggregates for the last `hours_back` hours (idempotent)."""
    with operator_scope(db) as tx:
        r = tx.fetchone("SELECT date_trunc('hour', now()) AS stop")
        stop = r["stop"]
        start = tx.fetchone("SELECT %(s)s::timestamptz - make_interval(hours => %(h)s) AS start",
                            {"s": stop, "h": hours_back})["start"]
        # the current hour in progress too, so the chart is fresh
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
        # device backup versions are pruned by devbackup.prune by the customer's rules (on every backup);
        # here only a safeguard for devices no longer backed up: nothing older than `backup_days`, the newest stays
        tx.execute(
            """DELETE FROM device_backup b WHERE taken_at < now() - make_interval(days => %(d)s)
               AND id <> (SELECT max(id) FROM device_backup x WHERE x.device_id = b.device_id)""",
            {"d": max(backup_days, 3700)})

