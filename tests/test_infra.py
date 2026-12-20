"""Infrastructure: tree from the gateway, ports on links, WAN (active/backup), STP root."""

from mtcontroller import infra

GW, SW, AP, LOST = "gw", "sw", "ap", "lost"
DEVS = [{"id": GW, "identity": "core-gw", "role": "gateway", "state": "adopted", "model": "RB5009"},
        {"id": SW, "identity": "sw-hala", "role": "switch", "state": "adopted", "model": "CRS328"},
        {"id": AP, "identity": "ap-hala", "role": "ap", "state": "offline", "model": "cAP ax"},
        {"id": LOST, "identity": "osamely", "role": "unknown", "state": "adopted"}]


def _if(name, mac, running="true"):
    return {"name": name, "type": "ether", "mac-address": mac, "running": running, "disabled": "false"}


INVS = {
    GW: {"interfaces": [_if("ether1", "AA:00:00:00:00:01"), _if("ether2", "AA:00:00:00:00:02", "false"),
                        _if("ether3", "AA:00:00:00:00:03")],
         "neighbors": [{"interface": "bridge/ether3", "mac-address": "BB:00:00:00:00:18", "identity": "sw-hala"},
                       {"interface": "ether1", "mac-address": "11:22:33:44:55:66", "identity": "isp-modem"}],
         "routes_default": [{"dst-address": "0.0.0.0/0", "gateway": "81.2.3.1", "immediate-gw": "81.2.3.1%ether1",
                             "distance": "1", "active": "true"},
                            {"dst-address": "0.0.0.0/0", "gateway": "192.168.8.1", "immediate-gw": "192.168.8.1%ether2",
                             "distance": "2", "active": "false"},
                            {"dst-address": "0.0.0.0/0", "gateway": "10.9.9.9", "routing-table": "vpn"}],
         "dhcp_client": [{"interface": "ether2", "address": "192.168.8.100/24", "gateway": "192.168.8.1", "status": "bound"}],
         "addresses": [{"address": "81.2.3.4/24", "interface": "ether1"}],
         "resource": {"cpu-load": "19", "free-memory": "330", "total-memory": "1000"}},
    SW: {"interfaces": [_if("ether1", "BB:00:00:00:00:01"), _if("ether24", "BB:00:00:00:00:18"),
                        _if("sfp-sfpplus1", "BB:00:00:00:00:19", "false")],
         "neighbors": [{"interface": "ether24", "mac-address": "AA:00:00:00:00:03", "identity": "core-gw"},
                       {"interface": "ether1", "mac-address": "CC:00:00:00:00:01", "identity": "ap-hala"}],
         "ethernet_monitor": [{"name": "ether1", "status": "link-ok", "rate": "100Mbps"}],
         "poe_monitor": [{"name": "ether1", "poe-out-power": "6.2"}, {"name": "ether2", "poe-out-power": "4.1"}],
         "stp_bridges": [{"name": "bridge", "root-bridge": "true"}], "bridges": [{"name": "bridge", "priority": "0x7000"}],
         "resource": {"cpu-load": "41"}},
    AP: {"interfaces": [_if("ether1", "CC:00:00:00:00:01")]},
    LOST: {"interfaces": [_if("ether1", "DD:00:00:00:00:01")]},
}


def test_tree_ports_wan_stp():
    r = infra.site_infra(DEVS, INVS)
    n = {x["id"]: x for x in r["nodes"]}
    assert r["nodes"][0]["id"] == GW and n[GW]["parent"] is None and n[GW]["cpu"] == 19 and n[GW]["mem"] == 67
    assert (n[SW]["parent"], n[SW]["parent_port"], n[SW]["uplink_port"]) == (GW, "ether3", "ether24")
    assert (n[AP]["parent"], n[AP]["parent_port"], n[AP]["level"]) == (SW, "ether1", 2)
    assert n[AP]["uplink_port"] is None  # an offline AP has no neighbour inventory
    assert n[LOST]["parent"] is None  # an unconnected device = another root
    assert n[SW]["stp_root"] and n[SW]["stp_priority"] == 0x7000 and n[SW]["poe_w"] == 10.3
    assert [p["cls"] for p in n[SW]["ports"]] == ["fe", "gbe", "down"]  # ether1, ether24, sfp
    wans = [(w["interface"], w["active"], w["address"]) for w in r["wans"] if w["device_id"] == GW]
    assert wans == [("ether1", True, "81.2.3.4"), ("ether2", False, "192.168.8.100")]  # the vpn table is ignored
    assert r["externals"] == [{"parent": GW, "port": "ether1", "label": "isp-modem", "platform": None, "address": None, "version": None}]
    assert any("ap-hala: offline" in w["text"] for w in r["warnings"])


def test_empty():
    out = infra.site_infra([], {})
    out.pop("_learn")
    assert out == {"nodes": [], "wans": [], "externals": [], "warnings": []}


def _sw(mac):
    return {"interfaces": [_if("ether1", mac)], "bridges": [{"name": "bridge"}]}


def test_unmanaged_switch_hub_upstream_and_lonely_stp_roots():
    """A lab situation: 4 MikroTiks behind an unmanaged switch, MNDP shows them all on the uplink,
    mgmt via DHCP on the bridge (that is not WAN) and each considers itself the STP root."""
    ids = ["ax", "cm", "sw", "ac"]
    macs = {"ax": "10:00:00:00:00:01", "cm": "10:00:00:00:00:02", "sw": "10:00:00:00:00:03", "ac": "10:00:00:00:00:04"}
    devs = [{"id": i, "identity": i.upper(), "role": "switch", "state": "adopted"} for i in ids]
    invs = {}
    for i in ids:
        inv = _sw(macs[i])
        inv["neighbors"] = [{"interface": "bridge/ether1", "mac-address": macs[o], "identity": o.upper(),
                             "discovered-by": "mndp"} for o in ids if o != i]
        inv["neighbors"].append({"interface": "bridge/ether1", "mac-address": "AA:AA:AA:AA:AA:AA", "identity": "router-zakaznika"})
        inv["dhcp_client"] = [{"interface": "bridge", "address": "192.168.77.8/24", "gateway": "192.168.77.1", "status": "bound"}]
        inv["routes_default"] = [{"dst-address": "0.0.0.0/0", "gateway": "192.168.77.1", "immediate-gw": "192.168.77.1%bridge",
                                  "distance": "1", "active": "true"}]
        inv["stp_bridges"] = [{"name": "bridge", "root-bridge": "true" if i != "ac" else "false",
                               "root-bridge-id": f"0x8000.{macs[i] if i != 'ac' else macs['ax']}", "root-port": "ether1"}]
        inv["bridges"] = [{"name": "bridge", "protocol-mode": "rstp"}]
        invs[i] = inv
    r = infra.site_infra(devs, invs)
    n = {x["id"]: x for x in r["nodes"]}
    hub = r["nodes"][0]
    assert hub["kind"] == "hub" and hub["parent"] is None and sorted(hub["members"]) == sorted(ids)
    assert all(n[i]["parent"] == hub["id"] and n[i]["uplink_port"] == "ether1" for i in ids)
    # DHCP on the bridge is not WAN; an unmanaged gateway above the hub, the customer router only once below the hub
    assert r["wans"] == [{"interface": None, "port": None, "gateway": "192.168.77.1", "address": None, "distance": None,
                          "active": True, "dhcp": None, "comment": None, "device_id": hub["id"], "upstream": True}]
    assert [e["label"] for e in r["externals"]] == ["router-zakaznika"] and r["externals"][0]["parent"] == hub["id"]
    # STP: the crown only for the one the others see too (AX has AC as root too); CM and SW only for themselves
    assert [i for i in ids if n[i]["stp_root"]] == ["ax"]
    assert any("jen sám pro sebe" in w["text"] for w in r["warnings"])
    assert any("nespravovaný switch" in w["text"] for w in r["warnings"])


def test_chain_with_mndp_flooding_is_direct():
    """GW → SW1 → SW2 in a row: MNDP passes through the bridge, GW sees both on ether3, but the direct link is only GW–SW1."""
    devs = [{"id": "gw", "identity": "GW", "role": "gateway", "state": "adopted"},
            {"id": "s1", "identity": "S1", "role": "switch", "state": "adopted"},
            {"id": "s2", "identity": "S2", "role": "switch", "state": "adopted"}]
    m = {"gw": "20:00:00:00:00:01", "s1": "20:00:00:00:00:02", "s2": "20:00:00:00:00:03"}
    nb = lambda iface, o: {"interface": iface, "mac-address": m[o], "identity": o.upper()}  # noqa: E731
    invs = {"gw": {"interfaces": [_if("ether3", m["gw"])], "neighbors": [nb("ether3", "s1"), nb("ether3", "s2")]},
            "s1": {"interfaces": [_if("ether24", m["s1"])], "neighbors": [nb("ether24", "gw"), nb("ether1", "s2")]},
            "s2": {"interfaces": [_if("ether1", m["s2"])], "neighbors": [nb("ether1", "gw"), nb("ether1", "s1")]}}
    n = {x["id"]: x for x in infra.site_infra(devs, invs)["nodes"]}
    assert (n["s1"]["parent"], n["s1"]["parent_port"], n["s1"]["uplink_port"]) == ("gw", "ether3", "ether24")
    assert (n["s2"]["parent"], n["s2"]["parent_port"], n["s2"]["uplink_port"]) == ("s1", "ether1", "ether1")
    assert not any(x.get("kind") == "hub" for x in n.values())


def test_uplinks_endpoint_parent_and_rate():
    """Device list: what the device is connected to (parent + port) and the uplink speed (like UniFi)."""
    from helpers import drop_db
    from test_flow import _login
    from test_modules import _adopted, _env

    from mtcontroller import inventory
    from mtcontroller.web.app import AppState, create_app

    db, name, settings, box, app, tid, sid = _env()
    try:
        gw = str(_adopted(db, box, tid, sid, "GW1", "10.200.1.1", "core-gw"))
        sw = str(_adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw-hala"))
        inv_gw = {k: INVS[GW][k] for k in ("interfaces", "neighbors", "routes_default", "dhcp_client")}
        inv_sw = {"interfaces": INVS[SW]["interfaces"], "neighbors": INVS[SW]["neighbors"],
                  "ethernet_monitor": [{"name": "ether24", "status": "link-ok", "rate": "1Gbps"}]}
        inventory.store(db, tid, gw, inv_gw, [])
        inventory.store(db, tid, sw, inv_sw, [])
        c = _login(create_app(AppState(settings, db, box, [])))
        u = c.get(f"/api/admin/tenants/{tid}/uplinks").json()
        assert u[sw] == {"parent_id": gw, "parent_label": "core-gw", "parent_port": "ether3", "uplink_port": "ether24",
                         "rate": "1Gbps", "wan": False}
        assert u[gw]["parent_id"] is None and u[gw]["wan"] is True
    finally:
        drop_db(name)


# --- map memory: devices must not jump between links when no cable moved -------------------------------

def _chain():
    """gw → s1 → s2 → ap in a row, MNDP floods through the bridge (each sees everyone behind its port) + MAC tables."""
    devs = [{"id": "gw", "identity": "GW", "role": "gateway", "state": "adopted"},
            {"id": "s1", "identity": "S1", "role": "switch", "state": "adopted"},
            {"id": "s2", "identity": "S2", "role": "switch", "state": "adopted"},
            {"id": "ap", "identity": "AP", "role": "ap", "state": "adopted"}]
    m = {"gw": "20:00:00:00:00:01", "s1": "20:00:00:00:00:02", "s2": "20:00:00:00:00:03", "ap": "20:00:00:00:00:04"}
    nb = lambda iface, o: {"interface": iface, "mac-address": m[o], "identity": o.upper()}       # noqa: E731
    fdb = lambda iface, o: {"mac-address": m[o], "on-interface": iface}                          # noqa: E731
    view = lambda down, up=None: (
        {"neighbors": [nb(p, o) for p, os in down.items() for o in os], "bridge_hosts": [fdb(p, o) for p, os in down.items() for o in os]})
    invs = {"gw": {"interfaces": [_if("ether3", m["gw"])], **view({"ether3": ["s1", "s2", "ap"]})},
            "s1": {"interfaces": [_if("ether24", m["s1"])], **view({"ether24": ["gw"], "ether1": ["s2", "ap"]})},
            "s2": {"interfaces": [_if("ether24", m["s2"])], **view({"ether24": ["gw", "s1"], "ether1": ["ap"]})},
            "ap": {"interfaces": [_if("ether1", m["ap"])], **view({"ether1": ["gw", "s1", "s2"]})}}
    return devs, invs


def _parents(out):
    return {n["id"]: n["parent"] for n in out["nodes"]}


def test_missing_view_does_not_reparent_children():
    """When one device returns neither neighbours nor a MAC table in an inventory, its descendants with memory stay in place."""
    devs, invs = _chain()
    full = infra.site_infra(devs, invs)
    assert _parents(full) == {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}
    # memory as learn() stores it: each device's view + the settled parent
    state = {d: {"seen": full["_learn"]["contrib"][d], "pinned": True, "parent": (full["_learn"]["tree"].get(d) or [None])[0],
                 "parent_port": (full["_learn"]["tree"].get(d) or [None, None])[1], "uplink_port": (full["_learn"]["tree"].get(d) or [None, None, None])[2]}
             for d in ("gw", "s1", "s2", "ap")}
    for blind in ("s1", "s2"):
        thin = {**invs, blind: {"interfaces": invs[blind]["interfaces"], "neighbors": [], "bridge_hosts": []}}
        # without memory: the descendant of the blind device jumps one level up (that is the bug)
        jumped = _parents(infra.site_infra(devs, thin))
        assert jumped != {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}, blind
        # with memory: the tree holds, the blind device is marked and the map says so
        out = infra.site_infra(devs, thin, state)
        assert _parents(out) == {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}, blind
        node = {n["id"]: n for n in out["nodes"]}[blind]
        assert node["uncertain"] == "stale" and any("nevrátil sousedy" in w["text"] for w in out["warnings"])
        # the blind device's raw view is empty → memory is not overwritten by it
        assert blind not in out["_learn"]["contrib"]
    # a view from memory alone (without a settled parent) is enough too – missing data = don't know, not "I see nobody"
    only_seen = {d: {"seen": v["seen"]} for d, v in state.items()}
    thin = {**invs, "s1": {"interfaces": invs["s1"]["interfaces"], "neighbors": [], "bridge_hosts": []}}
    assert _parents(infra.site_infra(devs, thin, only_seen)) == {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}


def test_parent_is_held_until_new_one_wins_three_times():
    """The settled parent beats a one-off different result; a real reconnection shows after HOLD matching steps."""
    from helpers import drop_db
    from test_modules import _adopted, _env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope, tenant_scope

    db, name, settings, box, app, tid, sid = _env()
    try:
        ids = {k: _adopted(db, box, tid, sid, k.upper() + "1", f"10.200.1.{i}", k) for i, k in enumerate(("gw", "s1", "s2", "ap"), start=1)}
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": ids["gw"]})
            tx.execute("UPDATE device SET identity = upper(identity) WHERE site_id = %(s)s", {"s": sid})
        _d, invs = _chain()
        put = lambda inv_by: [inventory.store(db, tid, ids[k], v, []) for k, v in inv_by.items()]      # noqa: E731

        def step():
            with tenant_scope(db, tid) as tx:
                out = infra.site_view(tx, sid, learn_tenant=tid)
            rev = {v: k for k, v in ids.items()}
            return {rev[n["id"]]: rev.get(n["parent"]) for n in out["nodes"] if n.get("kind") != "hub"}, {rev[n["id"]]: n.get("uncertain") for n in out["nodes"] if n.get("kind") != "hub"}

        put(invs)
        want = {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}
        assert step()[0] == want and step()[0] == want            # two steps: the memory is filled
        # AP reconnected from s2 to s1 (a real cable change): s2 stops seeing it behind itself, s1 sees it on another port
        m = {"gw": "20:00:00:00:00:01", "s1": "20:00:00:00:00:02", "s2": "20:00:00:00:00:03", "ap": "20:00:00:00:00:04"}
        nb = lambda iface, o: {"interface": iface, "mac-address": m[o], "identity": o.upper()}       # noqa: E731
        fdb = lambda iface, o: {"mac-address": m[o], "on-interface": iface}                          # noqa: E731
        view = lambda down: {"neighbors": [nb(p, o) for p, os in down.items() for o in os], "bridge_hosts": [fdb(p, o) for p, os in down.items() for o in os]}  # noqa: E731
        moved = {"s1": {"interfaces": invs["s1"]["interfaces"], **view({"ether24": ["gw"], "ether1": ["s2"], "ether5": ["ap"]})},
                 "s2": {"interfaces": invs["s2"]["interfaces"], **view({"ether24": ["gw", "s1", "ap"]})},
                 "ap": {"interfaces": invs["ap"]["interfaces"], **view({"ether1": ["gw", "s1", "s2"]})}}
        put(moved)
        new = {"gw": None, "s1": "gw", "s2": "s1", "ap": "s1"}
        p1, u1 = step()
        assert p1 == want and u1["ap"] == "held"                  # 1st step with a different result: holds
        # … but the change is visible right away: the topology draws it as a possible new connection (pending) and does not rearrange the picture
        with tenant_scope(db, tid) as tx:
            topo = infra.topology_view(tx, sid)
        pair = lambda e: (e["a"], e["b"])                                                            # noqa: E731
        solid = {pair(e) for e in topo["edges"] if not e.get("pending")}
        assert topo["root"] == ids["gw"] and solid == {(ids["gw"], ids["s1"]), (ids["s1"], ids["s2"]), (ids["s2"], ids["ap"])}
        pend = [e for e in topo["edges"] if e.get("pending")]
        assert [pair(e) for e in pend] == [(ids["s1"], ids["ap"])] and pend[0]["ports"][ids["s1"]] == "ether5"
        # the original parent (s2) has a fresh view and no longer sees the AP behind the old port → a certain change, the 2nd step is enough
        assert step()[0] == want                                   # 2nd step: the memory switched (output still old)
        p3, u3 = step()
        assert p3 == new and u3["ap"] is None                      # 3rd step: the AP is under s1
        with tenant_scope(db, tid) as tx:
            topo = infra.topology_view(tx, sid)
        assert not [e for e in topo["edges"] if e.get("pending")] and (ids["s1"], ids["ap"]) in {pair(e) for e in topo["edges"]}
        # a blind parent makes no certain change: s1 returns nothing → s2 would "jump" under the gateway, but it keeps holding (even after 3 steps)
        put({"s1": {"interfaces": invs["s1"]["interfaces"], "neighbors": [], "bridge_hosts": []}})
        for _ in range(4):
            assert step()[0] == new
        put({"s1": moved["s1"]})
        # a one-off swing back (one inventory with the old connection) no longer changes anything
        put({k: invs[k] for k in ("s1", "s2", "ap")})
        assert step()[0] == new
        put(moved)
        assert step()[0] == new and step()[0] == new
        # reading from the API does not change the memory
        with operator_scope(db) as tx:
            before = tx.fetchall("SELECT device_id, parent, cand_count FROM infra_state ORDER BY device_id")
        with tenant_scope(db, tid) as tx:
            infra.site_view(tx, sid)
        with operator_scope(db) as tx:
            assert tx.fetchall("SELECT device_id, parent, cand_count FROM infra_state ORDER BY device_id") == before
    finally:
        drop_db(name)


def test_uplink_is_an_anchor_while_the_link_never_dropped():
    """A device cannot appear elsewhere while its uplink never went down (link-downs unchanged, port running): a different
    result of the neighbour data is noise then. After a real link drop the usual quick confirmation applies."""
    from helpers import drop_db
    from test_modules import _adopted, _env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope, tenant_scope

    db, name, settings, box, app, tid, sid = _env()
    try:
        ids = {k: _adopted(db, box, tid, sid, k.upper() + "1", f"10.200.1.{i}", k) for i, k in enumerate(("gw", "s1", "s2", "ap"), start=1)}
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": ids["gw"]})
            tx.execute("UPDATE device SET identity = upper(identity) WHERE site_id = %(s)s", {"s": sid})
        _d, invs = _chain()
        m = {"gw": "20:00:00:00:00:01", "s1": "20:00:00:00:00:02", "s2": "20:00:00:00:00:03", "ap": "20:00:00:00:00:04"}

        def ifs(k, downs):
            # every switch port with a counter (the uplink and the ports towards the neighbours)
            ports = {"gw": ["ether3"], "s1": ["ether24", "ether1", "ether5"], "s2": ["ether24", "ether1"], "ap": ["ether1"]}[k]
            return [{**_if(p, m[k] if i == 0 else None), "running": "true", "link-downs": str(downs.get((k, p), 2))}
                    for i, p in enumerate(ports)]

        put = lambda inv_by: [inventory.store(db, tid, ids[k], v, []) for k, v in inv_by.items()]      # noqa: E731

        def step():
            with tenant_scope(db, tid) as tx:
                out = infra.site_view(tx, sid, learn_tenant=tid)
            rev = {v: k for k, v in ids.items()}
            return {rev[n["id"]]: rev.get(n["parent"]) for n in out["nodes"] if n.get("kind") != "hub"}

        base = {k: {**v, "interfaces": ifs(k, {})} for k, v in invs.items()}
        put(base)
        want = {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}
        assert step() == want and step() == want
        with operator_scope(db) as tx:
            r = tx.fetchone("SELECT uplink_downs, parent_downs FROM infra_state WHERE device_id = %(d)s", {"d": ids["ap"]})
        assert (r["uplink_downs"], r["parent_downs"]) == (2, 2)
        # the neighbour data now says "the AP hangs on s1 · ether5" – but no link went down anywhere
        nb = lambda iface, o: {"interface": iface, "mac-address": m[o], "identity": o.upper()}       # noqa: E731
        fdb = lambda iface, o: {"mac-address": m[o], "on-interface": iface}                          # noqa: E731
        view = lambda down: {"neighbors": [nb(p, o) for p, os in down.items() for o in os], "bridge_hosts": [fdb(p, o) for p, os in down.items() for o in os]}  # noqa: E731
        moved = lambda downs: {"s1": {"interfaces": ifs("s1", downs), **view({"ether24": ["gw"], "ether1": ["s2"], "ether5": ["ap"]})},  # noqa: E731
                               "s2": {"interfaces": ifs("s2", downs), **view({"ether24": ["gw", "s1", "ap"]})},
                               "ap": {"interfaces": ifs("ap", downs), **view({"ether1": ["gw", "s1", "s2"]})}}
        put(moved({}))
        for _ in range(infra.HOLD + 3):
            assert step() == want                      # far past the usual HOLD: the anchor holds
        # the safety net for a wrong first placement: after HOLD_STEADY steps in a row the new result wins anyway
        for _ in range(infra.HOLD_STEADY):
            step()
        new = {"gw": None, "s1": "gw", "s2": "s1", "ap": "s1"}
        assert step() == new
        # and back with a real link drop (the AP's uplink counter moved): the usual quick confirmation
        put({k: {**invs[k], "interfaces": ifs(k, {("ap", "ether1"): 3})} for k in ("s1", "s2", "ap")})
        for _ in range(infra.HOLD):
            step()
        assert step() == want
    finally:
        drop_db(name)


def test_flooded_external_neighbour_is_drawn_once():
    """A radio on a link between two switches announces itself to the whole network – every switch "sees" it. It may be in the map once."""
    info = lambda i, parent=None, pp=None, up=None, level=0: {"id": i, "parent": parent, "parent_port": pp, "uplink_port": up, "level": level}
    infos = {"gw": info("gw"), "mlyn": info("mlyn", "gw", "ether2", "ether1", 1), "kravin": info("kravin", "mlyn", "ether5", "ether1", 2),
             "statek": info("statek", "kravin", "ether8", "ether1", 3)}
    e = lambda parent, port, label: {"parent": parent, "port": port, "label": label}
    ext = [e("gw", "ether2", "Kravin-CL"), e("mlyn", "ether5", "Kravin-CL"), e("kravin", "ether1", "Kravin-CL"), e("statek", "ether1", "Kravin-CL"),   # on the mlyn–kravin link
           e("gw", "ether2", "tiskarna"), e("mlyn", "ether5", "tiskarna"), e("kravin", "ether4", "tiskarna"), e("statek", "ether1", "tiskarna"),     # on the edge port
           e("gw", "ether1", "isp-modem"),                                                                                                          # seen once
           e("mlyn", "ether1", "nad-koren"), e("kravin", "ether1", "nad-koren"), e("statek", "ether1", "nad-koren")]                                   # only via uplinks
    got = [(x["label"], x["parent"], x["port"]) for x in infra.dedupe_externals(ext, infos)]
    assert got == [("Kravin-CL", "mlyn", "ether5"), ("tiskarna", "kravin", "ether4"), ("isp-modem", "gw", "ether1"), ("nad-koren", "mlyn", "ether1")]
    # a foreign device we draw as a link does not stay among "other devices"
    out = {"nodes": [{"id": "mlyn", "kind": None, "parent": None, "parent_port": None, "level": 0, "clients": []}],
           "externals": [e("mlyn", "ether5", "Kravin-CL"), e("mlyn", "ether4", "tiskarna"), dict(e("mlyn", "ether5", "68:D7:9A:BE:0D:09"), address="192.168.93.50")]}
    infra.place_ext(out, {"links": [{"key": "K", "label": "MLtoKR", "sub": "a ↔ b", "where": {"device_id": "mlyn", "port": "ether5"}, "macs": [],
                                    "names": ["MICH-AP-MLYN", "Kravin-CL"], "ips": ["192.168.93.50", "192.168.93.51"]}], "devs": []})
    assert [x["label"] for x in out["externals"]] == ["tiskarna"]


def test_neighbours_reported_on_vlan_interface_get_port_from_mac_table():
    """Discovery only in the management network (interface list = VLAN interface on the bridge): the neighbour is reported on
    "vlan93-bridge" on every device. The port is taken from the MAC address table and the neighbour is drawn once, on the edge port."""
    A, B = "a", "b"
    devs = [{"id": A, "identity": "KR-TELE-SW", "role": "gateway", "state": "adopted"}, {"id": B, "identity": "KR-TELE-SW2", "role": "switch", "state": "adopted"}]
    vlan = lambda mac: {"name": "vlan93-bridge", "type": "vlan", "mac-address": mac, "running": "true", "disabled": "false"}
    nb = lambda mac, ident: {"interface": "vlan93-bridge", "mac-address": mac, "identity": ident, "platform": "NanoStation 5AC loco", "address": "192.168.93.52"}
    host = lambda mac, port: {"mac-address": mac, "on-interface": port, "local": "false"}
    RADIO, PRN = "B4:FB:E4:68:AF:C5", "00:11:32:EB:C1:3B"
    invs = {A: {"interfaces": [_if("ether8", "AA:00:00:00:00:08"), _if("ether5", "AA:00:00:00:00:05"), vlan("AA:00:00:00:00:08")],
                "neighbors": [nb(RADIO, "Kravin-AP"), nb(PRN, "tiskarna"), nb("0E:00:00:00:00:01", "bez-mac-v-tabulce")],
                "bridge_hosts": [host("BB:00:00:00:00:01", "ether8"), host(RADIO, "ether8"), host(PRN, "ether8")]},
            B: {"interfaces": [_if("ether1", "BB:00:00:00:00:01"), _if("ether4", "BB:00:00:00:00:04"), vlan("BB:00:00:00:00:01")],
                "neighbors": [nb(RADIO, "Kravin-AP"), nb(PRN, "tiskarna"), nb("0E:00:00:00:00:01", "bez-mac-v-tabulce")],
                "bridge_hosts": [host("AA:00:00:00:00:08", "ether1"), host(RADIO, "ether4"), host(PRN, "ether1")]}}
    r = infra.site_infra(devs, invs)
    n = {x["id"]: x for x in r["nodes"]}
    assert (n[B]["parent"], n[B]["parent_port"], n[B]["uplink_port"]) == (A, "ether8", "ether1")
    got = sorted((e["label"], e["parent"], e["port"]) for e in r["externals"])
    # the radio hangs on B:ether4 (edge port); the printer is seen only via the A–B link → at the port going down; without a MAC in the table once and without a port
    assert got == [("Kravin-AP", B, "ether4"), ("bez-mac-v-tabulce", A, ""), ("tiskarna", A, "ether8")]
    assert all("_mac" not in e for e in r["externals"]) and not any(e["port"] == "vlan93-bridge" for e in r["externals"])
