"""Infrastruktura: strom od gateway, porty na spojích, WAN (aktivní/záloha), STP root."""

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
    assert n[AP]["uplink_port"] is None  # offline AP nemá inventuru sousedů
    assert n[LOST]["parent"] is None  # nepropojené zařízení = další kořen
    assert n[SW]["stp_root"] and n[SW]["stp_priority"] == 0x7000 and n[SW]["poe_w"] == 10.3
    assert [p["cls"] for p in n[SW]["ports"]] == ["fe", "gbe", "down"]  # ether1, ether24, sfp
    wans = [(w["interface"], w["active"], w["address"]) for w in r["wans"] if w["device_id"] == GW]
    assert wans == [("ether1", True, "81.2.3.4"), ("ether2", False, "192.168.8.100")]  # vpn tabulka ignorována
    assert r["externals"] == [{"parent": GW, "port": "ether1", "label": "isp-modem", "platform": None, "address": None, "version": None}]
    assert any("ap-hala: offline" in w["text"] for w in r["warnings"])


def test_empty():
    out = infra.site_infra([], {})
    out.pop("_learn")
    assert out == {"nodes": [], "wans": [], "externals": [], "warnings": []}


def _sw(mac):
    return {"interfaces": [_if("ether1", mac)], "bridges": [{"name": "bridge"}]}


def test_unmanaged_switch_hub_upstream_and_lonely_stp_roots():
    """Situace z labu: 4 MikroTiky za nespravovaným switchem, MNDP je ukazuje všechny na uplinku,
    mgmt přes DHCP na bridgi (to není WAN) a každý se považuje za STP root."""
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
    # DHCP na bridgi není WAN; brána mimo správu nad hubem, router zákazníka jen jednou pod hubem
    assert r["wans"] == [{"interface": None, "port": None, "gateway": "192.168.77.1", "address": None, "distance": None,
                          "active": True, "dhcp": None, "comment": None, "device_id": hub["id"], "upstream": True}]
    assert [e["label"] for e in r["externals"]] == ["router-zakaznika"] and r["externals"][0]["parent"] == hub["id"]
    # STP: korunka jen tomu, koho vidí i ostatní (AX má za root i AC); CM a SW jen sami pro sebe
    assert [i for i in ids if n[i]["stp_root"]] == ["ax"]
    assert any("jen sám pro sebe" in w["text"] for w in r["warnings"])
    assert any("nespravovaný switch" in w["text"] for w in r["warnings"])


def test_chain_with_mndp_flooding_is_direct():
    """GW → SW1 → SW2 v řadě: MNDP projde bridgem, GW vidí na ether3 obě, ale přímý spoj je jen GW–SW1."""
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
    """Seznam zařízení: k čemu je zařízení připojené (rodič + port) a rychlost uplinku (jako UniFi)."""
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


# --- paměť mapy: zařízení nesmí skákat mezi spoji, když se žádný kabel nepohnul -------------------------------

def _chain():
    """gw → s1 → s2 → ap v řadě, MNDP zaplavuje přes bridge (každý vidí všechny za svým portem) + tabulky MAC."""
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
    """Když jedno zařízení při inventuře nevrátí sousedy ani tabulku MAC, jeho potomci s pamětí zůstanou na místě."""
    devs, invs = _chain()
    full = infra.site_infra(devs, invs)
    assert _parents(full) == {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}
    # paměť tak, jak ji uloží learn(): pohled každého zařízení + ustálený rodič
    state = {d: {"seen": full["_learn"]["contrib"][d], "pinned": True, "parent": (full["_learn"]["tree"].get(d) or [None])[0],
                 "parent_port": (full["_learn"]["tree"].get(d) or [None, None])[1], "uplink_port": (full["_learn"]["tree"].get(d) or [None, None, None])[2]}
             for d in ("gw", "s1", "s2", "ap")}
    for blind in ("s1", "s2"):
        thin = {**invs, blind: {"interfaces": invs[blind]["interfaces"], "neighbors": [], "bridge_hosts": []}}
        # bez paměti: potomek slepého zařízení přeskočí o patro výš (to je ta chyba)
        jumped = _parents(infra.site_infra(devs, thin))
        assert jumped != {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}, blind
        # s pamětí: strom drží, slepé zařízení je označené a mapa to řekne
        out = infra.site_infra(devs, thin, state)
        assert _parents(out) == {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}, blind
        node = {n["id"]: n for n in out["nodes"]}[blind]
        assert node["uncertain"] == "stale" and any("nevrátil sousedy" in w["text"] for w in out["warnings"])
        # syrový pohled slepého zařízení je prázdný → paměť se jím nepřepíše
        assert blind not in out["_learn"]["contrib"]
    # jen pohled z paměti (bez ustáleného rodiče) stačí taky – chybějící data = nevím, ne „nikoho nevidím“
    only_seen = {d: {"seen": v["seen"]} for d, v in state.items()}
    thin = {**invs, "s1": {"interfaces": invs["s1"]["interfaces"], "neighbors": [], "bridge_hosts": []}}
    assert _parents(infra.site_infra(devs, thin, only_seen)) == {"gw": None, "s1": "gw", "s2": "s1", "ap": "s2"}


def test_parent_is_held_until_new_one_wins_three_times():
    """Ustálený rodič přebíjí jednorázový jiný výsledek; skutečné přepojení se projeví po HOLD shodných krocích."""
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
        assert step()[0] == want and step()[0] == want            # dva kroky: paměť je naplněná
        # AP přepojený ze s2 na s1 (skutečná změna kabelu): s2 ho přestane vidět za sebou, s1 ho vidí na jiném portu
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
        assert p1 == want and u1["ap"] == "held"                  # 1. krok s jiným výsledkem: drží
        # … ale změna je vidět hned: topologie ji kreslí jako možné nové zapojení (pending) a obrázek nepřeskupí
        with tenant_scope(db, tid) as tx:
            topo = infra.topology_view(tx, sid)
        pair = lambda e: (e["a"], e["b"])                                                            # noqa: E731
        solid = {pair(e) for e in topo["edges"] if not e.get("pending")}
        assert topo["root"] == ids["gw"] and solid == {(ids["gw"], ids["s1"]), (ids["s1"], ids["s2"]), (ids["s2"], ids["ap"])}
        pend = [e for e in topo["edges"] if e.get("pending")]
        assert [pair(e) for e in pend] == [(ids["s1"], ids["ap"])] and pend[0]["ports"][ids["s1"]] == "ether5"
        # původní rodič (s2) má čerstvý pohled a AP za starým portem už nevidí → jistá změna, stačí 2. krok
        assert step()[0] == want                                   # 2. krok: paměť se přepnula (výstup ještě starý)
        p3, u3 = step()
        assert p3 == new and u3["ap"] is None                      # 3. krok: AP je pod s1
        with tenant_scope(db, tid) as tx:
            topo = infra.topology_view(tx, sid)
        assert not [e for e in topo["edges"] if e.get("pending")] and (ids["s1"], ids["ap"]) in {pair(e) for e in topo["edges"]}
        # slepý rodič jistou změnu nedělá: s1 nevrátí nic → s2 by „přeskočil“ pod bránu, ale drží se dál (ani po 3 krocích)
        put({"s1": {"interfaces": invs["s1"]["interfaces"], "neighbors": [], "bridge_hosts": []}})
        for _ in range(4):
            assert step()[0] == new
        put({"s1": moved["s1"]})
        # jednorázový výkyv zpět (jedna inventura se starým zapojením) už nic nezmění
        put({k: invs[k] for k in ("s1", "s2", "ap")})
        assert step()[0] == new
        put(moved)
        assert step()[0] == new and step()[0] == new
        # čtení z API paměť nemění
        with operator_scope(db) as tx:
            before = tx.fetchall("SELECT device_id, parent, cand_count FROM infra_state ORDER BY device_id")
        with tenant_scope(db, tid) as tx:
            infra.site_view(tx, sid)
        with operator_scope(db) as tx:
            assert tx.fetchall("SELECT device_id, parent, cand_count FROM infra_state ORDER BY device_id") == before
    finally:
        drop_db(name)


def test_flooded_external_neighbour_is_drawn_once():
    """Rádio na spoji mezi dvěma switchi ohlašuje samo sebe celé síti – každý switch ho „vidí“. V mapě smí být jednou."""
    info = lambda i, parent=None, pp=None, up=None, level=0: {"id": i, "parent": parent, "parent_port": pp, "uplink_port": up, "level": level}
    infos = {"gw": info("gw"), "mlyn": info("mlyn", "gw", "ether2", "ether1", 1), "kravin": info("kravin", "mlyn", "ether5", "ether1", 2),
             "statek": info("statek", "kravin", "ether8", "ether1", 3)}
    e = lambda parent, port, label: {"parent": parent, "port": port, "label": label}
    ext = [e("gw", "ether2", "Kravin-CL"), e("mlyn", "ether5", "Kravin-CL"), e("kravin", "ether1", "Kravin-CL"), e("statek", "ether1", "Kravin-CL"),   # na spoji mlyn–kravin
           e("gw", "ether2", "tiskarna"), e("mlyn", "ether5", "tiskarna"), e("kravin", "ether4", "tiskarna"), e("statek", "ether1", "tiskarna"),     # na koncovém portu
           e("gw", "ether1", "isp-modem"),                                                                                                          # viděný jednou
           e("mlyn", "ether1", "nad-koren"), e("kravin", "ether1", "nad-koren"), e("statek", "ether1", "nad-koren")]                                   # jen přes uplinky
    got = [(x["label"], x["parent"], x["port"]) for x in infra.dedupe_externals(ext, infos)]
    assert got == [("Kravin-CL", "mlyn", "ether5"), ("tiskarna", "kravin", "ether4"), ("isp-modem", "gw", "ether1"), ("nad-koren", "mlyn", "ether1")]
    # cizí zařízení, které kreslíme jako spoj, mezi „dalšími zařízeními“ nezůstane
    out = {"nodes": [{"id": "mlyn", "kind": None, "parent": None, "parent_port": None, "level": 0, "clients": []}],
           "externals": [e("mlyn", "ether5", "Kravin-CL"), e("mlyn", "ether4", "tiskarna"), dict(e("mlyn", "ether5", "68:D7:9A:BE:0D:09"), address="192.168.93.50")]}
    infra.place_ext(out, {"links": [{"key": "K", "label": "MLtoKR", "sub": "a ↔ b", "where": {"device_id": "mlyn", "port": "ether5"}, "macs": [],
                                    "names": ["MICH-AP-MLYN", "Kravin-CL"], "ips": ["192.168.93.50", "192.168.93.51"]}], "devs": []})
    assert [x["label"] for x in out["externals"]] == ["tiskarna"]


def test_neighbours_reported_on_vlan_interface_get_port_from_mac_table():
    """Discovery jen v síti správy (interface list = VLAN rozhraní na bridge): soused je hlášen na „vlan93-bridge“ na
    každém zařízení. Port se bere z tabulky MAC adres a soused se nakreslí jednou, na koncovém portu."""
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
    # rádio visí na B:ether4 (koncový port); tiskárna je vidět jen přes spoj A–B → u portu směrem dolů; bez MAC v tabulce jednou a bez portu
    assert got == [("Kravin-AP", B, "ether4"), ("bez-mac-v-tabulce", A, ""), ("tiskarna", A, "ether8")]
    assert all("_mac" not in e for e in r["externals"]) and not any(e["port"] == "vlan93-bridge" for e in r["externals"])
