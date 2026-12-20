"""Site infrastructure (like "Infrastructure Topology" in UniFi Network 10):
a tree WAN → gateway → switches → APs with ports on links, load, PoE and STP.

Source: inventories of managed devices – neighbours (MNDP/LLDP) for links, /ip/route 0.0.0.0/0 and /ip/dhcp-client
for WAN, /interface/bridge/monitor for the STP root, /system/resource for CPU and memory, the ethernet/PoE monitor for ports.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections import deque
from typing import Any

from . import stp

PORT_RE = re.compile(r"^(ether|sfp|combo|qsfp|wlan|wifi)")
PHYS_RE = re.compile(r"^(ether|sfp|combo|qsfp)")


def _rows(inv: dict, key: str) -> list[dict]:
    v = inv.get(key)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _obj(inv: dict, key: str) -> dict:
    v = inv.get(key)
    return v if isinstance(v, dict) else {}


def _true(v: Any) -> bool:
    return str(v).lower() in ("true", "yes")


def _port_of(iface: Any) -> str:
    """'bridge/ether3', 'ether3,bridge' → 'ether3' (the physical port takes precedence)."""
    parts = [p for p in re.split(r"[,/]", str(iface or "")) if p]
    for p in parts:
        if PORT_RE.match(p):
            return p
    return parts[0] if parts else ""


def _port_num(name: str) -> str:
    m = re.search(r"(\d+)(?!.*\d)", name or "")
    return m.group(1) if m else (name or "")


def _pct(free: Any, total: Any) -> int | None:
    try:
        return round(100 - 100 * int(free) / int(total))
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _ports(inv: dict) -> list[dict]:
    mon = {str(m.get("name")): m for m in _rows(inv, "ethernet_monitor")}
    out = []
    for i in _rows(inv, "interfaces"):
        name = str(i.get("name") or "")
        if i.get("type") != "ether" or not PHYS_RE.match(name):
            continue
        m = mon.get(name, {})
        if _true(i.get("disabled")):
            cls = "off"
        elif not _true(i.get("running")) or (m.get("status") and m.get("status") != "link-ok"):
            cls = "down"
        elif m.get("rate") and "G" not in str(m.get("rate")):
            cls = "fe"
        else:
            cls = "gbe"
        out.append({"name": name, "cls": cls})
    out.sort(key=lambda p: (not p["name"].startswith(("ether", "combo")), int(_port_num(p["name"]) or 0)))
    return out


def _wans(inv: dict) -> list[dict]:
    addrs: dict[str, str] = {}
    for a in _rows(inv, "addresses"):
        if not _true(a.get("disabled")) and a.get("interface"):
            addrs.setdefault(str(a["interface"]), str(a.get("address") or "").split("/")[0])
    dhcp = {str(d.get("interface")): d for d in _rows(inv, "dhcp_client") if not _true(d.get("disabled"))}
    out, seen = [], set()
    routes = [r for r in _rows(inv, "routes_default")
              if not _true(r.get("disabled")) and str(r.get("routing-table") or "main") == "main"]
    for r in sorted(routes, key=lambda r: int(str(r.get("distance") or "1")) if str(r.get("distance") or "1").isdigit() else 99):
        imm = str(r.get("immediate-gw") or "")
        iface = imm.split("%", 1)[1] if "%" in imm else ""
        gw = str(r.get("gateway") or "")
        if not iface and "%" in gw:
            iface = gw.split("%", 1)[1]
        key = iface or gw
        if key in seen:
            continue
        seen.add(key)
        d = dhcp.get(iface, {})
        out.append({"interface": iface or None, "port": _port_of(iface) if iface else None,
                    "gateway": gw.split("%")[0] or d.get("gateway"), "address": addrs.get(iface) or
                    str(d.get("address") or "").split("/")[0] or None,
                    "distance": r.get("distance"), "active": _true(r.get("active")),
                    "dhcp": d.get("status"), "comment": r.get("comment")})
    # a DHCP client without a default route in the inventory (e.g. add-default-route=no) – still a WAN candidate
    for iface, d in dhcp.items():
        if iface not in seen and _true(d.get("add-default-route", "yes")) and d.get("status") == "bound":
            out.append({"interface": iface, "port": _port_of(iface), "gateway": d.get("gateway"),
                        "address": str(d.get("address") or "").split("/")[0] or None, "distance": None,
                        "active": False, "dhcp": d.get("status"), "comment": None})
    return out


HOLD = 3            # this many times in a row a different parent must come out before the device moves in the map (steps every 5 min)
HOLD_SURE = 2       # it is enough when the original parent has a fresh view and no longer sees the device behind the old port
DOWNS_KEEP_MIN = 30 # a link drop noticed before the neighbours changed still counts this long
HOLD_STEADY = 12    # the uplink never went down (link-downs unchanged, port running, device online): a device cannot
                    # appear elsewhere – a different result is noise; it wins only after an hour (a wrong first placement)
MEMORY_H = 24       # how old a neighbour view is still used when the device returned none now


def site_infra(devices: list[dict], invs: dict[str, dict], state: dict | None = None) -> dict:
    """Site tree. `state` = the map memory (`load_state`): {device_id: {seen, parent, parent_port, uplink_port}}.

    Without memory the tree is computed only from what the devices report right now – and when one of them returns no
    neighbours in an inventory, its descendants "jump" one level up although no cable moved. With memory:
    - a device that sees nobody now contributes its last known view (missing data = don't know, not "nobody");
    - the parent changes only after another one comes out HOLD× in a row (`learn`); until then the settled one holds.
    The result carries `_learn` (the raw view and the raw tree) for `learn()`; the caller removes it before sending."""
    state = state or {}
    ids = [str(d["id"]) for d in devices]
    dev = {str(d["id"]): d for d in devices}
    owner: dict[str, str] = {}
    by_ident: dict[str, str] = {}
    for did in ids:
        inv = invs.get(did, {})
        for i in _rows(inv, "interfaces"):
            if i.get("mac-address"):
                owner[str(i["mac-address"]).upper()] = did
        for b in _rows(inv, "stp_bridges"):
            if b.get("current-mac-address"):
                owner[str(b["current-mac-address"]).upper()] = did
        if dev[did].get("identity"):
            by_ident[str(dev[did]["identity"])] = did

    # links between managed devices. MNDP (broadcast) passes through bridges, so a device on a port "sees"
    # all devices behind it, not just the direct neighbour. A direct link A–B: B is seen from A on port P, A from B on
    # port Q and the sets behind P and behind Q do not overlap. LLDP/CDP are always only direct neighbours.
    seen: dict[tuple[str, str], set[str]] = {}
    lldp: set[tuple[str, str, str]] = set()
    externals: list[dict] = []
    ext_seen: set[tuple] = set()
    has_nb = set()
    for a in ids:
        for n in _rows(invs.get(a, {}), "neighbors"):
            has_nb.add(a)
            b = owner.get(str(n.get("mac-address") or "").upper()) or by_ident.get(str(n.get("identity") or ""))
            port = _port_of(n.get("interface"))
            if b and b != a:
                seen.setdefault((a, port), set()).add(b)
                if re.search(r"lldp|cdp", str(n.get("discovered-by") or "")):
                    lldp.add((a, port, b))
            elif not b:
                key = (a, port, str(n.get("mac-address") or n.get("identity")))
                if key not in ext_seen:
                    ext_seen.add(key)
                    externals.append({"parent": a, "port": port, "label": n.get("identity") or n.get("mac-address"),
                                      "platform": n.get("board") or n.get("platform"), "address": n.get("address"),
                                      "version": n.get("version"), "_mac": str(n.get("mac-address") or "").upper()})
    # the bridge MAC address table (FDB): on which port a device sees the MACs of the other managed devices.
    # It is more reliable than neighbours – it knows every device traffic goes through, even when discovery reports
    # only VLAN interfaces or is turned off. Neighbours reported without a port (only VLAN / bridge) do not count.
    virtual: dict[str, set[str]] = {}
    for a in ids:
        inv = invs.get(a, {})
        # interfaces that are not ports (VLAN, bridge, tunnels…) – by type, not by name
        virtual[a] = {str(i.get("name")) for i in _rows(inv, "interfaces")
                       if str(i.get("type") or "").startswith(("vlan", "bridge", "vrrp", "veth", "loopback", "wg", "gre",
                                                               "eoip", "ipip", "vxlan", "pppoe", "sstp", "l2tp", "ovpn"))}
        fdb: dict[str, str] = {}
        for h in _rows(inv, "bridge_hosts"):
            if _true(h.get("local")):
                continue
            mac = str(h.get("mac-address") or "").upper()
            b = owner.get(mac)
            port = str(h.get("on-interface") or "")
            if port and port not in virtual[a]:
                fdb.setdefault(mac, port)
            if b and b != a and port:
                seen.setdefault((a, port), set()).add(b)
                has_nb.add(a)
        # An unmanaged neighbour reported only on a VLAN or bridge interface (discovery runs only in the management network): the real
        # port is told by the MAC address table. Where it is not in it, we do not know the port – and an unknown port must not be drawn as a port.
        for e in externals:
            if e["parent"] == a and (not e["port"] or e["port"] in virtual[a]):
                e["port"] = fdb.get(e["_mac"], "")
    # the raw view of each device (for the memory) and filling in from memory where the device sees nobody now
    contrib: dict[str, dict[str, list[str]]] = {}
    for (a, p), bs in seen.items():
        contrib.setdefault(a, {})[p] = sorted(bs)
    stale: set[str] = set()
    for a in ids:
        old = (state.get(a) or {}).get("seen")
        if a in contrib or not old:
            continue
        for p, bs in old.items():
            live = {b for b in bs if b in dev and b != a}
            if live:
                seen.setdefault((a, str(p)), set()).update(live)
        if any(k[0] == a for k in seen):
            stale.add(a)
            has_nb.add(a)
    for (a, p) in [k for k in seen if k[1] in virtual[k[0]]]:
        # the "port" is a VLAN or bridge interface: if we know the same device on a physical port too, drop the record
        rest = {b for b in seen[(a, p)] if not any(b in bs for (a2, p2), bs in seen.items() if a2 == a and p2 not in virtual[a])}
        if rest:
            seen[(a, p)] = rest
        else:
            del seen[(a, p)]
    ports: dict[tuple[str, str], str] = {}   # (a, b) → port on a
    for (a, p), bs in seen.items():
        for b in bs:
            if (a, p, b) in lldp:
                ports[(a, b)] = p
                continue
            for (b2, q), back in seen.items():
                if b2 == b and a in back and not (bs & back):
                    ports[(a, b)] = p
                    ports.setdefault((b, a), q)
    # tree from the gateway: a device's uplink = the port where it sees the gateway; parent = the nearest device that sees it
    # on a port other than its uplink port (the one with the smallest set of devices behind that port). It does not need
    # the devices to see each other completely, and gets a cascade switch → link → switch → AP right too.
    root0 = next((d for d in ids if dev[d].get("role") == "gateway" and any(a == d for a, _p in seen)), None)
    raw_tree: dict[str, list | None] = {}
    held: set[str] = set()
    if root0:
        uplink: dict[str, str] = {}
        for (a, p), bs in sorted(seen.items()):
            if a != root0 and root0 in bs:
                uplink.setdefault(a, p)
        tree: dict[str, tuple[str, str]] = {}
        for b in ids:
            if b == root0:
                continue
            anc = sorted((len(bs), a != root0, a, p) for (a, p), bs in seen.items()
                         if b in bs and a != b and (a == root0 or (a in uplink and uplink[a] != p)))
            if anc:
                tree[b] = (anc[0][2], anc[0][3])
        def uncycle() -> None:                   # safeguard against a loop with inconsistent tables
            for b in list(tree):
                x, hops = b, 0
                while x in tree and hops <= len(ids):
                    x, hops = tree[x][0], hops + 1
                if hops > len(ids):
                    del tree[b]

        uncycle()
        # the raw result (what came out of today's data) – the memory learns from it; the settled parent beats it until
        # another one comes out HOLD× in a row
        for b in ids:
            if b != root0:
                raw_tree[b] = [tree[b][0], tree[b][1], uplink.get(b)] if b in tree else None
        for b in ids:
            st = state.get(b) or {}
            par = st.get("parent")
            if b == root0 or not st.get("pinned") or not par or par not in dev or par == b:
                continue
            if b not in tree or tree[b][0] != par:
                tree[b] = (par, st.get("parent_port") or "")
                if st.get("uplink_port"):
                    uplink.setdefault(b, st["uplink_port"])
                held.add(b)
        uncycle()
        held &= set(tree)
        if tree:
            placed = set(tree) | {root0}
            ports = {k: v for k, v in ports.items() if k[0] not in placed and k[1] not in placed}
            for b, (a, p) in tree.items():
                ports[(a, b)] = p
                if b in uplink:
                    ports[(b, a)] = uplink[b]
    # a device without neighbour data (offline): to the observer that sees it as the only one behind a port
    for b in ids:
        if b in has_nb or any(x == b for _a, x in ports):
            continue
        obs = sorted(((len(bs), a, p) for (a, p), bs in seen.items() if b in bs))
        if obs and obs[0][0] == 1:
            ports[(obs[0][1], b)] = obs[0][2]
    # ports behind which there are several devices and none directly: an unmanaged switch ("hub") between them
    hub_of: dict[str, str] = {}
    hubs: dict[str, dict] = {}
    parent_uf: dict[str, str] = {}

    def find(x: str) -> str:
        while parent_uf.setdefault(x, x) != x:
            x = parent_uf[x]
        return x

    unexplained = {(a, p): bs for (a, p), bs in seen.items() if len(bs) > 1 and not any((a, b) in ports and ports[(a, b)] == p for b in bs)}
    for (a, p), bs in unexplained.items():
        for b in bs:
            if b not in has_nb or any(k[0] == b and a in v for k, v in unexplained.items()):
                parent_uf[find(a)] = find(b)
    groups: dict[str, set[str]] = {}
    for (a, p), bs in unexplained.items():
        for x in {a} | {b for b in bs if find(b) == find(a)}:
            groups.setdefault(find(a), set()).add(x)
    hub_port: dict[str, str | None] = {}
    for k, members in groups.items():
        if len(members) < 2:
            continue
        hid = f"hub-{len(hubs) + 1}"
        hubs[hid] = {"members": sorted(members)}
        for m in members:
            hub_of[m] = hid
            hub_port[m] = next((p for (a, p) in unexplained if a == m), None)
    adj: dict[str, set[str]] = {d: set() for d in list(ids) + list(hubs)}
    for a, b in ports:
        if hub_of.get(a) and hub_of.get(a) == hub_of.get(b) and ports.get((a, b)) == hub_port.get(a):
            continue   # a connection via a hub, not direct
        adj[a].add(b)
        adj[b].add(a)
    for hid, h in hubs.items():
        for m in h["members"]:
            adj[hid].add(m)
            adj[m].add(hid)
    infos: dict[str, dict] = {}
    for did in ids:
        inv = invs.get(did, {})
        res = _obj(inv, "resource")
        mon = _rows(inv, "stp_bridges")
        prio = next((b.get("priority") for b in _rows(inv, "bridges") if b.get("priority")), None)
        infos[did] = {
            "id": did, "label": dev[did].get("identity") or dev[did].get("serial"), "model": dev[did].get("model"),
            "role": dev[did].get("role"), "state": dev[did].get("state"), "version": dev[did].get("ros_version"),
            "controlled": bool(dev[did].get("controlled")),   # managed (the controller configures it) – a dot in the map
            "cpu": int(res["cpu-load"]) if str(res.get("cpu-load", "")).isdigit() else None,
            "mem": _pct(res.get("free-memory"), res.get("total-memory")),
            "poe_w": round(sum(float(p.get("poe-out-power") or 0) for p in _rows(inv, "poe_monitor")), 1),
            "stp_root": any(_true(b.get("root-bridge")) for b in mon),
            "stp_priority": int(str(prio), 16) if prio and str(prio).startswith("0x") else (int(prio) if str(prio or "").isdigit() else None),
            "ports": _ports(inv), "wans": _wans(inv),
            "parent": None, "level": 0, "uplink_port": None, "parent_port": None,
        }

    # own WAN only for the gateway (role gateway) or on a routed physical port; a DHCP client / default
    # route on a bridge or VLAN of a switch and AP is only a management address – the site gateway is then unmanaged
    bridged = {did: {str(b.get("name")) for b in _rows(invs.get(did, {}), "bridges")} for did in ids}
    upstream: list[dict] = []
    for did in ids:
        own = []
        for w in infos[did]["wans"]:
            iface = str(w.get("interface") or "")
            if infos[did]["role"] == "gateway" or (PHYS_RE.match(iface) and iface not in bridged[did]) or \
                    re.match(r"^(pppoe|lte|wg|l2tp|sstp|ovpn)", iface) and not iface.startswith("mtc"):
                own.append(w)
            elif w.get("gateway"):
                rp = next((str(m.get("root-port")) for m in _rows(invs.get(did, {}), "stp_bridges")
                           if m.get("root-port") and str(m.get("name")) == iface), None)
                upstream.append(dict(w, port=rp or w.get("port"), device_id=did))
        infos[did]["wans"] = own
    # STP root: the crown only for the one the others see as root too (or the device is alone in the site)
    st = stp.site_stp(devices, invs)
    followers: dict[str, int] = {}
    for b in st["bridges"]:
        if b["root_device"] and b["protocol"] != "none":
            followers[b["root_device"]] = followers.get(b["root_device"], 0) + 1
    self_roots = [d for d in ids if infos[d]["stp_root"]]
    for did in ids:
        lab = infos[did]["label"]
        infos[did]["stp_root"] = infos[did]["stp_root"] and (followers.get(lab, 0) >= 2 or len(self_roots) == 1)
    lonely = [infos[d]["label"] for d in self_roots if not infos[d]["stp_root"]]
    for hid, h in hubs.items():
        infos[hid] = {"id": hid, "kind": "hub", "label": "Nespravovaný switch / síť", "model": None,
                      "role": "hub", "state": "adopted", "version": None, "cpu": None, "mem": None, "poe_w": 0,
                      "stp_root": False, "stp_priority": None, "ports": [], "wans": [], "members": h["members"],
                      "parent": None, "level": 0, "uplink_port": None, "parent_port": None}

    # root: gateway → device with WAN → hub (network above the devices) → STP root → first
    def rank(did: str) -> tuple:
        i = infos[did]
        return (i["role"] != "gateway", not i["wans"], i.get("kind") != "hub", not i["stp_root"], i["state"] != "adopted",
                i["label"] or "")

    def link_ports(a: str, b: str) -> tuple:
        if infos[a].get("kind") == "hub":
            return None, hub_port.get(b)
        if infos[b].get("kind") == "hub":
            return hub_port.get(a), None
        # a VLAN interface or bridge name is not a port – rather "unknown" than a misleading label
        pa, pb = ports.get((a, b)), ports.get((b, a))
        return (None if pa in virtual.get(a, ()) else pa, None if pb in virtual.get(b, ()) else pb)

    order: list[str] = []
    visited: set[str] = set()
    for root in sorted(infos, key=rank):
        if root in visited:
            continue
        visited.add(root)
        q = deque([root])
        while q:
            a = q.popleft()
            order.append(a)
            for b in sorted(adj[a], key=lambda x: (ROLE_ORDER.get(infos[x]["role"], 9), infos[x]["label"] or "")):
                if b in visited:
                    continue
                visited.add(b)
                pp, up = link_ports(a, b)
                infos[b].update(parent=a, level=infos[a]["level"] + 1, parent_port=pp, uplink_port=up)
                q.append(b)

    wans = []
    for did in order:
        if infos[did]["parent"] is None:
            for w in infos[did]["wans"]:
                wans.append(dict(w, device_id=did))
    if not wans and upstream:
        # an unmanaged gateway (e.g. the customer's router): a card above the tree root
        root = order[0] if order else None
        gws = sorted({u["gateway"] for u in upstream if u.get("gateway")})
        u0 = next((u for u in upstream if hub_of.get(u["device_id"]) == root or u["device_id"] == root), upstream[0])
        wans.append({"interface": None, "port": None if root and infos[root].get("kind") == "hub" else u0.get("port"),
                     "gateway": ", ".join(gws), "address": None, "distance": None, "active": True, "dhcp": None,
                     "comment": None, "device_id": root, "upstream": True})
    warnings = [w for w in st["warnings"] if w["severity"] == "warning"]
    if len(lonely) > 1 or (lonely and any(i["stp_root"] for i in infos.values())):
        warnings.append({"severity": "warning", "text": f"STP: {', '.join(lonely)} se považuje za root jen sám pro sebe – "
                         "BPDU mezi zařízeními neprochází (jiný protokol STP, vypnuté STP na mezilehlém switchi nebo "
                         "filtrace) – riziko smyčky"})
    for hid, h in hubs.items():
        names_h = [infos[m]["label"] for m in h["members"]]
        warnings.append({"severity": "info", "text": f"{', '.join(names_h)} jsou propojené přes nespravovaný switch nebo "
                         "síť (vidí se navzájem na stejném portu) – zapni LLDP (/ip neighbor discovery-settings "
                         "protocol=cdp,lldp,mndp) pro přesnou mapu"})
    if st["blocked"]:
        warnings.append({"severity": "info", "text": f"STP blokuje {len(st['blocked'])} port(y) – v síti je redundantní cesta "
                                                    "(v pořádku, pokud je záměrná)"})
    for did in ids:
        if infos[did]["state"] == "offline":
            warnings.append({"severity": "warning", "text": f"{infos[did]['label']}: offline – spoj k němu je přerušený"})
    externals = dedupe_externals(externals, infos)
    for e in externals:
        e.pop("_mac", None)
    # unmanaged neighbours seen via a hub only once (under the hub)
    ext_out, ext_keys = [], set()
    for e in externals:
        par = hub_of.get(e["parent"]) if hub_port.get(e["parent"]) == e["port"] else None
        k = (par or e["parent"], e["label"])
        if k in ext_keys:
            continue
        ext_keys.add(k)
        ext_out.append(dict(e, parent=par, port=None) if par else e)
    for did in ids:
        if did in stale and infos[did]["state"] != "offline":
            infos[did]["uncertain"] = "stale"
            warnings.append({"severity": "info", "text": f"{infos[did]['label']}: při poslední inventuře nevrátil sousedy – "
                             "mapa u něj drží poslední známé zapojení"})
        elif did in held:
            infos[did]["uncertain"] = "held"
            # what comes out of today's data: the map shows it as a possible new connection until it is confirmed
            raw = raw_tree.get(did)
            if raw and raw[0] in infos:
                infos[did]["pending"] = {"parent": raw[0], "parent_port": raw[1], "uplink_port": raw[2]}
    return {"nodes": [infos[d] for d in order], "wans": wans, "externals": ext_out, "warnings": warnings,
            "_learn": {"contrib": contrib, "tree": raw_tree, "rooted": bool(root0), "links": _link_states(invs),
                       "state": {did: dev[did].get("state") for did in ids}}}


def _link_states(invs: dict[str, dict]) -> dict[str, dict]:
    """{device: {port: [running, link-downs or None]}} – whether a link could have been replugged."""
    out: dict[str, dict] = {}
    for did, inv in invs.items():
        ports = {}
        for i in _rows(inv, "interfaces"):
            ld = str(i.get("link-downs") if i.get("link-downs") is not None else "")
            ports[str(i.get("name") or "")] = [_true(i.get("running")), int(ld) if ld.isdigit() else None]
        out[did] = ports
    return out


def _uplink_dropped(lr: dict, did: str, stored: list, base: tuple) -> bool | None:
    """Did the settled uplink of the device go down since it was last confirmed? True / False / None = cannot tell
    (no counters – a wireless uplink, an old inventory)."""
    if (lr.get("state") or {}).get(did) not in (None, "adopted"):
        return True                                   # offline or being provisioned: anything could have happened
    links = lr.get("links") or {}
    seen = []
    for dev_id, port, was in ((did, stored[2], base[0]), (stored[0], stored[1], base[1])):
        cur = (links.get(dev_id or "") or {}).get(port or "")
        if cur is None or cur[1] is None or was is None:
            continue
        seen.append(not cur[0] or cur[1] != was)
    return any(seen) if seen else None


def _downs(lr: dict, dev_id: Any, port: Any) -> int | None:
    cur = ((lr.get("links") or {}).get(str(dev_id or "")) or {}).get(port or "")
    return cur[1] if cur else None


def load_state(tx: Any, site_id: Any) -> dict:
    """Site map memory for `site_infra`: the last known view (not older than MEMORY_H) and the settled parent."""
    out: dict[str, dict] = {}
    for r in tx.fetchall(
            """SELECT s.device_id, s.seen, s.pinned, s.parent, s.parent_port, s.uplink_port,
                      (s.seen_at > now() - make_interval(hours => %(h)s)) AS fresh
               FROM infra_state s JOIN device d ON d.id = s.device_id WHERE d.site_id = %(s)s""",
            {"s": str(site_id), "h": MEMORY_H}):
        seen = r["seen"] if isinstance(r["seen"], dict) else (json.loads(r["seen"]) if r["seen"] else None)
        out[str(r["device_id"])] = {"seen": seen if r["fresh"] else None, "pinned": bool(r["pinned"]),
                                    "parent": str(r["parent"]) if r["parent"] else None,
                                    "parent_port": r["parent_port"], "uplink_port": r["uplink_port"]}
    return out


def learn(tx: Any, tenant_id: Any, devices: list[dict], result: dict) -> int:
    """Memory step (called from the regular map snapshot, not when reading): stores non-empty neighbour views and moves the
    settled parent where another one came out HOLD× in a row. Returns the number of devices that moved in the map."""
    lr = result.get("_learn") or {}
    moved = 0
    now = dt.datetime.now(dt.timezone.utc)
    cur = {str(r["device_id"]): r for r in tx.fetchall(
        "SELECT device_id, pinned, parent, parent_port, uplink_port, cand, cand_count, uplink_downs, parent_downs, downs_at "
        "FROM infra_state WHERE device_id IN "
        "(SELECT jsonb_array_elements_text(%(ids)s)::uuid)", {"ids": [str(d["id"]) for d in devices]})}
    for d in devices:
        did = str(d["id"])
        p: dict[str, Any] = {"t": str(tenant_id), "d": did}
        seen = lr.get("contrib", {}).get(did)
        if seen:
            tx.execute("""INSERT INTO infra_state (device_id, tenant_id, seen, seen_at) VALUES (%(d)s, %(t)s, %(seen)s, now())
                          ON CONFLICT (device_id) DO UPDATE SET seen = EXCLUDED.seen, seen_at = now(), updated_at = now()""",
                       {**p, "seen": seen})
        if not lr.get("rooted") or did not in lr.get("tree", {}):
            continue                                   # without a tree from the gateway (or the root) there is nothing to settle
        raw = lr["tree"][did]                          # [parent, parent port, uplink] or None
        old = cur.get(did)
        stored = [str(old["parent"]) if old["parent"] else None, old["parent_port"], old["uplink_port"]] if old and old["pinned"] else None
        same = stored is not None and ((raw is None and stored[0] is None) or (raw is not None and raw[0] == stored[0] and raw[1] == stored[1]))
        if stored is None or same:
            # first placement, or unchanged (only possibly fills in the uplink port) → the candidate is reset
            # the link-drop counters of this (confirmed) connection are the baseline for "did the uplink go down?"
            up = (raw[2] if raw else None) or (stored[2] if stored else None)
            ud, pd = _downs(lr, did, up), (_downs(lr, raw[0], raw[1]) if raw else None)
            changed = bool(old) and stored is not None and (
                (ud is not None and old["uplink_downs"] is not None and ud != old["uplink_downs"])
                or (pd is not None and old["parent_downs"] is not None and pd != old["parent_downs"]))
            keep = changed and not (old["downs_at"] and old["downs_at"] < now - dt.timedelta(minutes=DOWNS_KEEP_MIN))
            tx.execute("""INSERT INTO infra_state (device_id, tenant_id, pinned, parent, parent_port, uplink_port, cand, cand_count,
                                                   uplink_downs, parent_downs)
                          VALUES (%(d)s, %(t)s, true, %(par)s, %(pp)s, %(up)s, NULL, 0, %(ud)s, %(pd)s)
                          ON CONFLICT (device_id) DO UPDATE SET pinned = true, parent = EXCLUDED.parent,
                              parent_port = EXCLUDED.parent_port, uplink_port = coalesce(EXCLUDED.uplink_port, infra_state.uplink_port),
                              cand = NULL, cand_count = 0, updated_at = now(),
                              -- a changed counter replaces the baseline only after DOWNS_KEEP_MIN (see the migration)
                              uplink_downs = CASE WHEN %(keep)s THEN infra_state.uplink_downs ELSE EXCLUDED.uplink_downs END,
                              parent_downs = CASE WHEN %(keep)s THEN infra_state.parent_downs ELSE EXCLUDED.parent_downs END,
                              downs_at = CASE WHEN %(changed)s AND %(keep)s THEN coalesce(infra_state.downs_at, now()) ELSE NULL END""",
                       {**p, "par": raw[0] if raw else None, "pp": raw[1] if raw else None, "up": raw[2] if raw else None,
                        "ud": ud, "pd": pd, "changed": changed, "keep": keep})
            continue
        cand = old["cand"] if isinstance(old["cand"], (list, type(None))) else json.loads(old["cand"])
        n = (old["cand_count"] + 1) if cand == raw else 1
        # a more certain change: the original parent sent a fresh view and no longer has the device behind the old port (the cable really is
        # elsewhere) and the new parent has a fresh view too. A blind parent (without a view) does not meet this – there it keeps waiting HOLD.
        fresh = lr.get("contrib", {})
        sure = (stored[0] in fresh and did not in (fresh[stored[0]].get(stored[1] or "") or [])
                and (raw is None or raw[0] in fresh))
        # uplinks are anchors: while the settled uplink never went down the device cannot hang elsewhere
        dropped = _uplink_dropped(lr, did, stored, (old["uplink_downs"], old["parent_downs"]))
        need = HOLD_STEADY if dropped is False else (HOLD_SURE if sure else HOLD)
        if n >= need:
            moved += 1
            tx.execute("""UPDATE infra_state SET parent = %(par)s, parent_port = %(pp)s, uplink_port = %(up)s, cand = NULL,
                          cand_count = 0, uplink_downs = %(ud)s, parent_downs = %(pd)s, downs_at = NULL, updated_at = now()
                          WHERE device_id = %(d)s""",
                       {**p, "par": raw[0] if raw else None, "pp": raw[1] if raw else None, "up": raw[2] if raw else None,
                        "ud": _downs(lr, did, raw[2]) if raw else None, "pd": _downs(lr, raw[0], raw[1]) if raw else None})
        else:
            tx.execute("UPDATE infra_state SET cand = %(c)s::jsonb, cand_count = %(n)s, updated_at = now() WHERE device_id = %(d)s",
                       {**p, "c": json.dumps(raw), "n": n})
    return moved


ROLE_ORDER = {"gateway": 0, "switch": 1, "ptp": 2, "ap": 3, "unknown": 4}


def cable_pairs(devs: list[dict], invs: dict[str, dict]) -> set[tuple[str, str]]:
    """Ports connected directly by a cable: two managed devices see each other in discovery (LLDP/MNDP) on a physical port and
    nobody else is seen on either of those two ports. A dumb switch between them would carry the discovery of other
    devices too (MNDP is broadcast), so a mutual and only neighbour = a cable, not an unmanaged switch.
    Returns {(device, port)} for both sides."""
    owner: dict[str, str] = {}
    by_name: dict[str, str] = {}
    for d in devs:
        did = str(d["id"])
        for n in (d.get("identity"), d.get("serial")):
            if n:
                by_name.setdefault(str(n), did)
        for i in _rows(invs.get(did, {}), "interfaces"):
            if i.get("mac-address"):
                owner.setdefault(str(i["mac-address"]).upper(), did)
    seen: dict[tuple[str, str], set[str]] = {}
    for d in devs:
        did = str(d["id"])
        for n in _rows(invs.get(did, {}), "neighbors"):
            peer = owner.get(str(n.get("mac-address") or "").upper()) or by_name.get(str(n.get("identity") or "")) or \
                "?" + str(n.get("mac-address") or n.get("identity") or "")
            for part in re.split(r"[,/]", str(n.get("interface") or "")):
                if PHYS_RE.match(part):
                    seen.setdefault((did, part), set()).add(peer)
    out: set[tuple[str, str]] = set()
    for (a, pa), peers in seen.items():
        if len(peers) != 1:
            continue
        b = next(iter(peers))
        if b == a or b.startswith("?"):
            continue
        back = [pb for (x, pb), ps in seen.items() if x == b and ps == {a}]
        if len(back) == 1:
            out |= {(a, pa), (b, back[0])}
    return out


SHARED_RUNS = 3   # how many client inventories in a row a client must stay "between" devices before it is proof of a switch


def insert_unmanaged(out: dict, wireless: set[tuple[str, str]] | None = None, cables: set[tuple[str, str]] | None = None) -> int:
    """Unmanaged switch between devices: when wired clients also hang on the port through which the parent leads to a
    managed child, there must be something that branches between them (a dumb switch, a foreign wireless link…).
    A "hub" node with the `guess` flag is inserted into the tree; children and clients from that port move under it.
    Called only after clients are added to the nodes. Returns the number of inserted nodes.
    `wireless` = (device, interface) of wireless links between managed devices – there is no switch in the air, no node
    is inserted there (not even for an AP with several managed stations).
    `cables` = ports provably connected by a cable (`cable_pairs`): between the only child and the parent on such a port
    there is no switch – clients that "hang" there are only behind the child whose MAC table does not have them right now."""
    nodes = out.get("nodes") or []
    by_id = {n["id"]: n for n in nodes}
    groups: dict[tuple[str, str], list[dict]] = {}
    for n in nodes:
        a, p = n.get("parent"), n.get("parent_port")
        if a in by_id and p and by_id[a].get("kind") != "hub" and n.get("kind") != "hub":
            groups.setdefault((a, p), []).append(n)
    added = 0
    for (a, p), kids in groups.items():
        if wireless and (a, p) in wireless:
            continue
        if cables and (a, p) in cables and len(kids) == 1:
            continue
        parent = by_id[a]
        wired = [c for c in parent.get("clients") or [] if c.get("port") == p and not c.get("ssid")]
        # proof of branching: a client the parent sees on this port and at the same time the child on its upward port
        # (loc = shared), and that for several inventories in a row. A client only "hanging" on the port (the child does not
        # have it in its table right now, roaming, a stale entry) is no proof – it belongs behind the child. Without the certainty data (older data)
        # every wired client is taken as before.
        proof = [c for c in wired if "loc" not in c or (c.get("loc") == "shared" and (c.get("loc_runs") or 0) >= SHARED_RUNS)]
        if not proof and len(kids) < 2:
            continue
        hub_why = {"shared": len(proof), "kids": len(kids), "port": p}
        added += 1
        hid = f"usw-{a}-{p}"
        hub = {"id": hid, "kind": "hub", "guess": True, "label": "Nespravovaný switch (odhad)", "model": None, "role": "hub",
               "state": "adopted", "version": None, "cpu": None, "mem": None, "poe_w": 0, "stp_root": False,
               "stp_priority": None, "ports": [], "wans": [], "members": [a] + [k["id"] for k in kids],
               "parent": a, "level": parent.get("level", 0) + 1, "uplink_port": None, "parent_port": p, "clients": wired,
               "why": hub_why}
        parent["clients"] = [c for c in parent.get("clients") or [] if c not in wired]
        for k in kids:
            k["parent"], k["parent_port"] = hid, None
        nodes.insert(nodes.index(parent) + 1, hub)
        by_id[hid] = hub

        def bump(nid: str, seen: set[str]) -> None:   # children are one level lower
            for x in nodes:
                if x.get("parent") == nid and x["id"] not in seen:
                    seen.add(x["id"])
                    x["level"] = by_id[nid]["level"] + 1
                    bump(x["id"], seen)

        bump(hid, {hid})
    return added


def dedupe_externals(externals: list[dict], infos: dict[str, dict]) -> list[dict]:
    """Leaves an unmanaged neighbour in the map only where it really is.

    Discovery (MNDP, CDP, LLDP forwarded by a bridge, Ubiquiti discovery) spreads through the whole network, so every
    switch "sees" the same device – on its uplink or on a port to another switch. Drawing it everywhere is noise. Rule: if
    it is seen on an edge port (neither uplink nor a port to another managed device), only those places apply; otherwise
    it lies on a link between two devices and belongs to the deepest port going down; and if it is seen only via
    uplinks, to the device closest to the root (from where a node of an unmanaged switch may take it over). Places where
    we do not know the port (empty – a neighbour reported only on a VLAN interface and the MAC not in the table) give way
    to those where we know it."""
    down = {(n["parent"], n["parent_port"]) for n in infos.values() if n.get("parent") and n.get("parent_port")}
    groups: dict[str, list[dict]] = {}
    for e in externals:
        groups.setdefault(str(e["label"]), []).append(e)
    keep: set[int] = set()
    for es in groups.values():
        lvl = lambda e: (infos.get(e["parent"]) or {}).get("level") or 0
        known = [e for e in es if e["port"]]
        if not known:
            # nowhere do we know the port (discovery only in the management network and the MAC in no table): once, at the device closest to the root
            keep.add(id(min(es, key=lvl)))
            continue
        es = known
        if len(es) == 1:
            keep.add(id(es[0]))
            continue
        ups = [e for e in es if e["port"] and e["port"] == (infos.get(e["parent"]) or {}).get("uplink_port")]
        downs = [e for e in es if (e["parent"], e["port"]) in down and e not in ups]
        edge = [e for e in es if e not in ups and e not in downs]
        if edge:
            keep.update(id(e) for e in edge)
        elif downs:
            keep.add(id(max(downs, key=lvl)))
        else:
            top = min(lvl(e) for e in ups)
            keep.update(id(e) for e in ups if lvl(e) == top)
    return [e for e in externals if id(e) in keep]


def _xt(kind: str, x: dict) -> dict:
    """What the map needs to know about a foreign device or link (the node gets this as `xt`)."""
    out = {"type": kind, "label": x["label"], "sub": x["sub"], "bad": bool(x.get("bad"))}
    for k in ("key", "id", "signal", "cap", "distance", "ports", "ports_up", "ptmp"):   # `down` and `uplink` are filled in by place_ext
        if x.get(k) is not None:
            out[k] = x[k]
    return out


def _link_below(x: dict, root: str | None, by_id: dict) -> set[str] | None:
    """Managed devices behind the link (on the side away from the map root), by the MAC tables of its radios.

    The radio knows the side of each MAC address: cable or air. The side with the root is "up"; devices on the other side
    are behind the link. Without the root in the table the smaller side is taken. If we know the tables of both ends, the
    intersection applies. None = no table (the link is then placed only by the radio MAC location)."""
    cands = []
    union = bool(x.get("union"))          # PtMP without the transmitter table: behind the link is what is behind any client
    for sd in x.get("sides") or []:
        w = {i for i in sd.get("wire") or [] if i in by_id}
        a = {i for i in sd.get("air") or [] if i in by_id}
        if not w and not a:
            continue
        cands.append(a if root in w else w if root in a else (w if len(w) <= len(a) else a))
    if not cands:
        return None
    out = cands[0]
    for c in cands[1:]:
        out = (out | c) if union else ((out & c) or out)
    return out


def _station_below(st: dict, root: str | None, by_id: dict) -> set[str]:
    """Managed devices behind a PtMP client (its MAC address table: the cable side, unless the root is there)."""
    sd = st.get("side") or {}
    w = {i for i in sd.get("wire") or [] if i in by_id}
    a = {i for i in sd.get("air") or [] if i in by_id}
    return a if root in w else w


def ptmp_stations(nodes: list[dict], by_id: dict, ap: dict, stations: list[dict], root: str | None) -> None:
    """Adds its clients under the PtMP transmitter node; moves managed devices behind a client under it."""
    for st in stations:
        sid = f"xt-sta-{st['mac'] or st['label']}"
        if sid in by_id:
            continue
        node = {"id": sid, "kind": "hub", "guess": False, "label": st["label"], "model": None, "role": "hub",
                "state": "adopted", "version": None, "cpu": None, "mem": None, "poe_w": 0, "stp_root": False,
                "stp_priority": None, "ports": [], "wans": [], "members": [ap["id"]], "parent": ap["id"],
                "level": ap.get("level", 0) + 1, "uplink_port": None, "parent_port": None, "clients": [],
                "xt": {"type": "sta", "label": st["label"], "sub": st.get("sub") or "", "signal": st.get("signal"),
                       "cap": st.get("cap"), "bad": bool(st.get("bad"))}}
        below = _station_below(st, root, by_id)
        for n in nodes:
            if n.get("parent") == ap["id"] and n["id"] in below:
                n["parent"], n["parent_port"] = sid, None
                n["level"] = node["level"] + 1
        nodes.insert(nodes.index(ap) + 1, node)
        by_id[sid] = node


def place_ext(out: dict, pl: dict) -> int:
    """Draws foreign devices into the map tree (extdev.placements): wireless links and devices read via SNMP.

    Foreign radios and switches are bridges – in the tree of managed devices they are seen only as a port behind which
    there is another device and "some wired clients", i.e. exactly what `insert_unmanaged` estimates an unmanaged switch
    from. So it is called only after it and gives a name to what is already in the tree.

    Where a foreign device belongs is best told by its own MAC address table: which managed devices it has below it
    (switch: behind ports other than the uplink; link: on the side away from the root). The node then goes above them – an
    estimated switch that has exactly these children turns into it, otherwise it is inserted between the parent and the
    children. Outer devices are placed before inner ones, so two links in a row come out in a row. Without a table the
    location of its own MAC remains (`where`): the estimate on that port, insertion between parent and child, or a leaf.
    The node is of the `hub` kind (the UI and other code can draw it that way) and carries `xt` with the data. Returns the
    number drawn."""
    nodes = out.get("nodes") or []
    by_id = {n["id"]: n for n in nodes}
    done = 0
    # a foreign device we know and draw as a link or a node must not also show as "another device" on the port
    names = {n for x in (pl.get("links") or []) + (pl.get("devs") or []) for n in x.get("names") or []}
    ips = {i for x in (pl.get("links") or []) + (pl.get("devs") or []) for i in x.get("ips") or []}
    if out.get("externals"):
        out["externals"] = [e for e in out["externals"] if e.get("label") not in names and not (e.get("address") and e["address"] in ips)]
    root = next((n["id"] for n in nodes if not n.get("parent") and n.get("kind") != "hub"), None)

    def bump(nid: str, seen: set[str]) -> None:
        for x in nodes:
            if x.get("parent") == nid and x["id"] not in seen:
                seen.add(x["id"])
                x["level"] = by_id[nid]["level"] + 1
                bump(x["id"], seen)

    def new_node(nid: str, x: dict, xt: dict, parent: dict, port: str | None, kids: list[dict]) -> None:
        node = {"id": nid, "kind": "hub", "guess": False, "label": x["label"], "model": None, "role": "hub", "state": "adopted",
                "version": None, "cpu": None, "mem": None, "poe_w": 0, "stp_root": False, "stp_priority": None, "ports": [],
                "wans": [], "members": [parent["id"]] + [k["id"] for k in kids], "parent": parent["id"],
                "level": parent.get("level", 0) + 1, "uplink_port": None, "parent_port": port, "clients": [], "xt": xt}
        for k in kids:
            k["parent"], k["parent_port"] = nid, None
        nodes.insert(nodes.index(parent) + 1, node)
        by_id[nid] = node
        bump(nid, {nid})

    def take_hub(hub: dict, x: dict, xt: dict, macs: set[str]) -> None:
        hub["xt"], hub["guess"], hub["label"] = xt, False, x["label"]
        hub["clients"] = [c for c in hub.get("clients") or [] if c.get("mac") not in macs]

    def above(top: list[str], nid: str, x: dict, xt: dict, macs: set[str]) -> bool:
        """Places a node directly above the devices `top` (they have a common parent)."""
        parents = {by_id[i].get("parent") for i in top}
        par = by_id.get(next(iter(parents))) if len(parents) == 1 else None
        if par is None:
            return False
        if par.get("kind") == "hub":
            kids = {n["id"] for n in nodes if n.get("parent") == par["id"]}
            if not par.get("xt") and kids == set(top):
                take_hub(par, x, xt, macs)                      # the estimate above exactly these devices is this device
            else:
                new_node(nid, x, xt, par, None, [by_id[i] for i in top])   # under another (already named) node: in a row
            return True
        ports = {by_id[i].get("parent_port") for i in top}
        if len(ports) != 1:
            return False
        port = next(iter(ports))
        par["clients"] = [c for c in par.get("clients") or [] if not (c.get("port") == port and c.get("mac") in macs)]
        new_node(nid, x, xt, par, port, [by_id[i] for i in top])
        return True

    jobs = []
    for kind, items in (("link", pl.get("links") or []), ("dev", pl.get("devs") or [])):
        for x in items:
            xt = _xt(kind, x)
            below: set[str] | None = None
            if kind == "link":
                below = _link_below(x, root, by_id)
            else:
                behind = {port: [i for i in ids if i in by_id] for port, ids in (x.get("behind") or {}).items()}
                behind = {port: ids for port, ids in behind.items() if ids}
                if behind:
                    up = next((port for port, ids in behind.items() if root in ids), None) or max(behind, key=lambda q: len(behind[q]))
                    via = {i: port for port, ids in behind.items() if port != up for i in ids}
                    below = set(via)
                    xt["uplink"] = up
                    xt["down"] = sorted(f"{by_id[i].get('label') or i}: {via[i]}" for i in via if by_id[i].get("parent") not in via)
            jobs.append((kind, x, xt, below))
    # outer ones first (more devices below them), so the inner ones are inserted under them; on a tie links before switches
    jobs.sort(key=lambda j: (-(len(j[3]) if j[3] else 0), j[0] != "link"))
    def stations_of(x: dict, xt: dict) -> None:
        if x.get("ptmp"):
            node = next((n for n in nodes if n.get("xt") is xt), None)
            if node is not None:
                ptmp_stations(nodes, by_id, node, x.get("stations") or [], root)

    for kind, x, xt, below in jobs:
        macs = set(x.get("macs") or []) | {s["mac"] for s in x.get("stations") or [] if s.get("mac")}
        nid = f"xt-{kind}-{x.get('key') or x.get('id')}"
        if below:
            top = [i for i in below if by_id[i].get("parent") not in below and by_id[i].get("kind") != "hub"]
            if top and above(top, nid, x, xt, macs):
                done += 1
                stations_of(x, xt)
                continue
        where = x.get("where")
        if not where:
            continue
        a, p = where["device_id"], where["port"]
        parent = by_id.get(a)
        if parent is None or parent.get("kind") == "hub":
            continue
        hub = by_id.get(f"usw-{a}-{p}")
        if below is None and hub is not None and not hub.get("xt"):
            take_hub(hub, x, xt, macs)
            done += 1
            stations_of(x, xt)
            continue
        # The table says nothing managed is below it (below == set()), or the port is already taken: a leaf on the port.
        # Without a table and without an estimate: between the parent and the child on that port.
        kids = [] if (hub is not None or below is not None) else [n for n in nodes if n.get("parent") == a
                                                                     and n.get("parent_port") == p and n.get("kind") != "hub"]
        parent["clients"] = [c for c in parent.get("clients") or [] if not (c.get("port") == p and c.get("mac") in macs)]
        if hub is not None:
            hub["clients"] = [c for c in hub.get("clients") or [] if c.get("mac") not in macs]
        new_node(nid, x, xt, parent, p, kids)
        done += 1
        stations_of(x, xt)
    # MAC addresses of drawn foreign devices are not "clients" anywhere in the tree (the inner link is seen from the outer node too)
    placed = {m for _k, x, xt, _b in jobs for m in (x.get("macs") or []) if any(n.get("xt") is xt for n in nodes)}
    if placed:
        for n in nodes:
            if n.get("clients"):
                n["clients"] = [c for c in n["clients"] if c.get("mac") not in placed]
    return done


def overlay_topology(nodes: list[dict], edges: list[dict], pl: dict) -> None:
    """The same for the Topology: a link or an SNMP device as a node on an edge from the port where it hangs. A neighbour the
    device reported itself (LLDP/MNDP) that is the same unit is not drawn a second time."""
    names = {n for x in (pl.get("links") or []) + (pl.get("devs") or []) for n in x.get("names") or []}
    ips = {i for x in (pl.get("links") or []) + (pl.get("devs") or []) for i in x.get("ips") or []}
    gone = {n["id"] for n in nodes if str(n["id"]).startswith("ext:") and (n.get("label") in names or (n.get("address") and n["address"] in ips))}
    nodes[:] = [n for n in nodes if n["id"] not in gone]
    edges[:] = [e for e in edges if e["a"] not in gone and e["b"] not in gone]
    for kind, items in (("link", pl.get("links") or []), ("dev", pl.get("devs") or [])):
        for x in items:
            if not x.get("where"):
                continue
            a, p = x["where"]["device_id"], x["where"]["port"]
            if not any(n["id"] == a for n in nodes):
                continue
            nid = f"xt-{kind}-{x.get('key') or x.get('id')}"
            nodes.append({"id": nid, "label": x["label"], "managed": False, "model": x["sub"], "xt": _xt(kind, x)})
            e = next((e for e in edges if not e.get("pending") and e["a"] == a and e["ports"].get(a) == p
                      and not str(e["b"]).startswith(("ext:", "xt-"))), None)
            sts = {}
            for st in x.get("stations") or []:
                sid = f"xt-sta-{st['mac'] or st['label']}"
                nodes.append({"id": sid, "label": st["label"], "managed": False, "model": st.get("sub") or "",
                              "xt": {"type": "sta", "label": st["label"], "sub": st.get("sub") or "", "signal": st.get("signal"),
                                     "cap": st.get("cap"), "bad": bool(st.get("bad"))}})
                edges.append({"a": nid, "b": sid, "ports": {}})
                sd = st.get("side") or {}
                for dev in sd.get("wire") or []:
                    sts[dev] = sid
            if e is None:
                edges.append({"a": a, "b": nid, "ports": {a: p}})
                continue
            b, pb = e["b"], e["ports"].get(e["b"])
            e["b"], e["ports"] = nid, {a: p}
            edges.append({"a": sts.get(b, nid), "b": b, "ports": {b: pb}})


# inventory sections the site map is composed from
SECTIONS = ["interfaces", "neighbors", "resource", "ethernet_monitor", "poe_monitor", "stp_bridges",
            "stp_ports", "bridges", "bridge_ports", "routes_default", "dhcp_client", "addresses", "bridge_hosts"]


def site_view(tx: Any, site_id: Any, *, learn_tenant: Any = None) -> dict:
    """The site map as the UI shows it: the device tree, connected clients at their devices and estimated unmanaged
    switches. Shared by the API and the topology snapshots (time travel).
    `learn_tenant` (only the regular snapshot): after computing it moves the map memory – reading from the API does not change the memory."""
    from . import clientmeta, inventory

    sid = str(site_id)
    devs = tx.fetchall("""SELECT id, serial, identity, model, role::text AS role, state::text AS state, ros_version,
                                 (managed_at IS NOT NULL) AS controlled
                          FROM device WHERE site_id = %(s)s AND state IN ('adopted', 'offline', 'provisioning')""",
                       {"s": sid})
    invs = {str(d["id"]): inventory.load(tx, d["id"], SECTIONS) for d in devs}
    # connected clients (the last client inventory within 10 min) with MAC, label and logo
    cl = [dict(r) for r in tx.fetchall(
        """SELECT mac, ip, hostname, device_id, port, vlan, ssid, signal, loc, loc_runs FROM client
           WHERE site_id = %(s)s AND last_seen > now() - interval '10 minutes' AND device_id IS NOT NULL
           ORDER BY port, mac""", {"s": sid})]
    clientmeta.annotate(tx, cl)
    wl = {(str(r["a_device"]), r["a_iface"]) for r in tx.fetchall(
        "SELECT a_device, a_iface FROM wlink WHERE site_id = %(s)s AND kind <> 'foreign'", {"s": sid})}
    out = site_infra(devs, invs, load_state(tx, sid))
    if learn_tenant is not None:
        learn(tx, learn_tenant, devs, out)
    out.pop("_learn", None)
    by_dev: dict[str, list] = {}
    for c in cl:
        c["device_id"] = str(c["device_id"])
        by_dev.setdefault(c["device_id"], []).append(c)
    for n in out["nodes"]:
        n["clients"] = by_dev.get(n["id"], [])
    insert_unmanaged(out, wl, cable_pairs(devs, invs))
    from . import extdev

    place_ext(out, extdev.placements(tx, sid))
    return out



def topology_view(tx: Any, site_id: Any) -> dict:
    """Site topology from the same settled tree as the Site map.

    Previously every neighbour record was drawn as an edge: MNDP passes through bridges, so every device was a
    "neighbour" of every other, the skeleton was built from the node with the most edges and the whole picture rearranged
    with every thinner inventory. Now: edges between managed devices are only the direct links from the tree
    (parent–child, with ports), the root is given (`root`), and what comes out of today's data differently from the
    settled connection goes as a `pending` edge (dashed) – the change is visible right away, but the picture does not
    rearrange until it is confirmed. An unmanaged neighbour hangs on a single device: the one that sees it on a port that
    leads neither to the parent nor to a child (the deepest in the tree)."""
    from . import inventory

    sid = str(site_id)
    devs = tx.fetchall("""SELECT id, serial, identity, model, role::text AS role, state::text AS state, ros_version
                          FROM device WHERE site_id = %(s)s AND state <> 'removed'""", {"s": sid})
    invs = {str(d["id"]): inventory.load(tx, d["id"], SECTIONS) for d in devs}
    tree = site_infra(devs, invs, load_state(tx, sid))
    by_id = {n["id"]: n for n in tree["nodes"]}
    nodes, edges = [], []
    for n in tree["nodes"]:
        if n.get("kind") == "hub":
            nodes.append({"id": n["id"], "label": n["label"], "managed": False, "model": None, "hub": True})
        else:
            nodes.append({"id": n["id"], "label": n["label"], "managed": True, "state": n["state"], "model": n["model"],
                          "uncertain": n.get("uncertain")})
        if n["parent"]:
            edges.append({"a": n["parent"], "b": n["id"], "ports": {n["parent"]: n["parent_port"], n["id"]: n["uplink_port"]}})
        pend = n.get("pending")
        if pend and pend["parent"] != n["parent"]:
            edges.append({"a": pend["parent"], "b": n["id"], "pending": True,
                          "ports": {pend["parent"]: pend["parent_port"], n["id"]: pend["uplink_port"]}})
    # ports that lead to another managed device (up or down) – a neighbour seen only through them is "somewhere further"
    busy: dict[str, set] = {}
    for n in tree["nodes"]:
        if n.get("uplink_port"):
            busy.setdefault(n["id"], set()).add(n["uplink_port"])
        if n["parent"] and n.get("parent_port"):
            busy.setdefault(n["parent"], set()).add(n["parent_port"])
    best: dict[str, tuple] = {}
    for e in tree["externals"]:
        par = e.get("parent")
        if par not in by_id or not e.get("label"):
            continue
        direct = e.get("port") not in busy.get(par, set())
        key = (direct, by_id[par]["level"], str(by_id[par]["label"] or ""))
        if e["label"] not in best or key > best[e["label"]][0]:
            best[e["label"]] = (key, e)
    for label in sorted(best):
        e = best[label][1]
        eid = f"ext:{label}"
        nodes.append({"id": eid, "label": label, "managed": False, "model": e.get("platform"), "address": e.get("address"),
                      "platform": e.get("platform"), "version": e.get("version")})
        edges.append({"a": e["parent"], "b": eid, "ports": {e["parent"]: e.get("port")}})
    from . import extdev

    overlay_topology(nodes, edges, extdev.placements(tx, sid))
    root = next((n["id"] for n in tree["nodes"] if not n["parent"]), None)
    return {"nodes": nodes, "edges": edges, "root": root, "warnings": tree["warnings"]}
