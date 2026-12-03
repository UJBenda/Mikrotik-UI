"""Adopce na jeden krok: řetězec po schválení až do řízeného stavu."""

import copy

from test_switchcfg import INTENT_RAW, INV, _managed_inv, _takeover_env

from mtcontroller import adoptflow, inventory
from mtcontroller.db import operator_scope, tenant_scope


def _flow(db, did):
    with operator_scope(db) as tx:
        return tx.fetchone("SELECT adopt_flow, managed_at FROM device WHERE id = %(d)s", {"d": did})


def _start(db, tid, sw, target="switch"):
    with tenant_scope(db, tid) as tx:
        adoptflow.start(tx, tid, sw, target, None, None, True)


def test_simple_switch_goes_to_takeover_plan():
    from helpers import drop_db
    from test_flow import _login

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        _start(db, tid, sw)
        assert _flow(db, sw)["adopt_flow"]["step"] == "provision"
        assert adoptflow.step(db, settings, box, tid, sw) == "inventory"
        # stará inventura (před schválením) nestačí – čeká na novou
        assert adoptflow.step(db, settings, box, tid, sw) is None
        inventory.store(db, tid, sw, copy.deepcopy(INV), [])
        # lokalita bez sítí: čeká s vysvětlením
        assert adoptflow.step(db, settings, box, tid, sw) == "takeover"
        assert "nemá sítě" in _flow(db, sw)["adopt_flow"]["msg"]
        assert c.put(f"/api/admin/tenants/{tid}/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        # simple → převzetí načisto bez ptaní: plán schválený a ve frontě
        assert adoptflow.run_all(db, settings, box) == 1
        f = _flow(db, sw)["adopt_flow"]
        assert f["step"] == "takeover_wait" and f["plan_id"], f
        with operator_scope(db) as tx:
            p = tx.fetchone("SELECT module, status::text AS s FROM config_plan WHERE id = %(i)s", {"i": f["plan_id"]})
        assert p == {"module": "takeover", "s": "queued"}
        # převzetí potvrzené (zařízení řízené) → Wi-Fi → hotovo
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET managed_at = now() WHERE id = %(d)s", {"d": sw})
        assert adoptflow.step(db, settings, box, tid, sw) == "wifi"
        assert adoptflow.step(db, settings, box, tid, sw) == "done"
        assert adoptflow.step(db, settings, box, tid, sw) is None
        devs = c.get(f"/api/admin/tenants/{tid}/devices").json()
        assert devs[0]["adopt_flow"]["step"] == "done"
        with operator_scope(db) as tx:
            steps = [r["after"]["step"] for r in tx.fetchall(
                "SELECT after FROM audit_log WHERE action = 'device.adopt_flow' ORDER BY id")]
        assert steps == ["inventory", "takeover", "takeover_wait", "wifi", "done"], steps
    finally:
        drop_db(name)


def test_custom_needs_confirm_and_conforming_without_reset():
    from helpers import drop_db
    from test_flow import _login

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        _start(db, tid, sw)
        adoptflow.step(db, settings, box, tid, sw)
        inv = copy.deepcopy(INV)
        inv["fw_filter"] = [{"chain": "input", "action": "drop", "comment": "moje pravidlo"}]
        inventory.store(db, tid, sw, inv, [])
        assert adoptflow.step(db, settings, box, tid, sw) == "needs_confirm"
        f = _flow(db, sw)["adopt_flow"]
        assert "vlastní konfiguraci" in f["msg"] and f["removed"]
        assert adoptflow.run_all(db, settings, box) == 0  # čeká na uživatele
        # „ponechat ke sledování“ řetězec ukončí; „přepsat“ pokračuje převzetím
        r = c.post(base + f"/devices/{sw}/adopt", json_body={"action": "overwrite"})
        assert r.status_code == 200, r.text
        assert r.json()["adopt_flow"]["step"] == "takeover_wait"
        r = c.post(base + f"/devices/{sw}/adopt", json_body={"action": "monitor"})
        assert r.json()["adopt_flow"] is None
        # conforming (VLAN na jednom bridgi): řízené hned, bez resetu, rozdíl doladí sladění
        with operator_scope(db) as tx:
            tx.execute("UPDATE config_plan SET status = 'discarded' WHERE device_id = %(d)s", {"d": sw})
        _start(db, tid, sw)
        adoptflow.step(db, settings, box, tid, sw)
        inventory.store(db, tid, sw, _managed_inv(), [])
        assert adoptflow.step(db, settings, box, tid, sw) == "wifi"
        assert _flow(db, sw)["managed_at"] is not None
        with operator_scope(db) as tx:
            assert not tx.fetchone("SELECT 1 FROM config_plan WHERE device_id = %(d)s AND module = 'takeover' "
                                   "AND status = 'queued'", {"d": sw})
    finally:
        drop_db(name)


def test_approve_with_mode_starts_flow():
    from helpers import drop_db
    from test_flow import _login

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET state = 'pending', site_id = NULL WHERE id = %(d)s", {"d": sw})
        base = f"/api/admin/tenants/{tid}"
        r = c.post(base + f"/devices/{sw}/approve", json_body={"site_id": sid, "mode": "ap", "ap_group": "g-x"})
        assert r.status_code == 400 and "skupina" in r.json()["detail"]
        r = c.post(base + f"/devices/{sw}/approve", json_body={"site_id": sid, "mode": "switch", "identity": "SW-nove"})
        assert r.status_code == 200, r.text
        d = c.get(base + "/devices").json()[0]
        assert d["role"] == "switch" and d["adopt_flow"]["step"] == "provision" and d["adopt_flow"]["target"] == "switch"
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT role FROM device_intent WHERE device_id = %(d)s", {"d": sw})["role"] == "switch"
    finally:
        drop_db(name)


def test_monitored_device_can_be_taken_into_management():
    from helpers import drop_db
    from test_flow import _login

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        assert c.post(base + f"/devices/{sw}/adopt", json_body={"action": "manage", "target": "x"}).status_code == 400
        r = c.post(base + f"/devices/{sw}/adopt", json_body={"action": "manage", "target": "switch"})
        assert r.status_code == 200 and r.json()["adopt_flow"]["step"] == "inventory", r.text
        assert c.post(base + f"/devices/{sw}/adopt", json_body={"action": "retry"}).json()["adopt_flow"]["step"] == "inventory"
        with operator_scope(db) as tx:
            acts = {x["action"] for x in tx.fetchall("SELECT action FROM audit_log")}
        assert {"device.manage_start", "device.adopt_flow", "device.adopt_decide"} <= acts
    finally:
        drop_db(name)


def test_site_auto_adopt_approves_by_model():
    """Lokalita s automatickou adopcí: ohlášené zařízení se schválí samo s rolí podle modelu;
    bez ptaní se pak převezme jen tovární konfigurace (jednoduchá počká na člověka)."""
    from helpers import AsgiClient, drop_db
    from test_flow import _login, _setup

    assert adoptflow.suggest_target("cAP ax", True) == "ap" and adoptflow.suggest_target("cAP ax", False) == "switch"
    assert adoptflow.suggest_target("RB5009UG+S+", True) == "monitor" and adoptflow.suggest_target("CRS326-24G-2S+", True) == "switch"
    db, name, settings, box, providers, app = _setup()
    try:
        c = _login(app)
        tid = c.post("/api/admin/tenants", json_body={"name": "Firma A"}).json()["id"]
        sid = c.post(f"/api/admin/tenants/{tid}/sites", json_body={"name": "Praha"}).json()["id"]
        dev = AsgiClient(app, "checkin.test", client_ip="203.0.113.5")

        def register(serial, model):
            token = c.post(f"/api/admin/tenants/{tid}/adoption-tokens", json_body={"site_id": sid}).json()["token"]
            r = dev.post(f"/adopt/{token}/register", json_body={"serial": serial, "model": model, "version": "7.20.1",
                                                                "mac": "AA:BB:CC:00:00:01"})
            assert r.status_code == 200, r.text

        register("SER0001", "CRS326-24G-2S+")
        d = c.get(f"/api/admin/tenants/{tid}/devices").json()[0]
        assert d["state"] == "pending" and not d["adopt_flow"]  # výchozí: ruční schválení
        # jen na omezenou dobu a volitelně jen pro vyjmenovaná sériová čísla
        for bad in ({"enabled": True, "hours": 0}, {"enabled": True, "hours": 500}, {"enabled": True, "serials": "SER 0002; x"}):
            assert c.request("PUT", f"/api/admin/tenants/{tid}/sites/{sid}/auto-adopt", json_body=bad).status_code == 400, bad
        r = c.request("PUT", f"/api/admin/tenants/{tid}/sites/{sid}/auto-adopt", json_body={"enabled": True, "serials": "ser0003"})
        assert r.status_code == 200 and r.json()["serials"] == ["SER0003"] and r.json()["until"]
        register("SER0009", "CRS326-24G-2S+")          # není na seznamu → čeká na člověka
        d9 = next(x for x in c.get(f"/api/admin/tenants/{tid}/devices").json() if x["serial"] == "SER0009")
        assert d9["state"] == "pending"
        r = c.request("PUT", f"/api/admin/tenants/{tid}/sites/{sid}/auto-adopt", json_body={"enabled": True, "hours": 2})
        assert r.status_code == 200 and r.json()["serials"] == []
        s0 = c.get(f"/api/admin/tenants/{tid}/sites").json()[0]
        assert s0["auto_adopt"] is True and s0["auto_adopt_until"]
        register("SER0002", "CRS326-24G-2S+")
        d = next(x for x in c.get(f"/api/admin/tenants/{tid}/devices").json() if x["serial"] == "SER0002")
        assert d["state"] != "pending" and d["role"] == "switch"
        assert d["adopt_flow"]["step"] == "provision" and d["adopt_flow"]["auto"] is True
        with operator_scope(db) as tx:
            acts = {x["action"] for x in tx.fetchall("SELECT action FROM audit_log")}
            did = d["id"]
            tx.execute("UPDATE device SET state = 'adopted' WHERE id = %(d)s", {"d": did})
        assert {"site.auto_adopt", "device.auto_adopt", "device.approve", "device.auto_adopt_skipped"} <= acts
        # okno vypršelo: další zařízení čeká na člověka a lokalita hlásí vypnuto
        with operator_scope(db) as tx:
            tx.execute("UPDATE site SET auto_adopt_until = now() - make_interval(mins => 1) WHERE id = %(s)s", {"s": sid})
        register("SER0004", "CRS326-24G-2S+")
        d4 = next(x for x in c.get(f"/api/admin/tenants/{tid}/devices").json() if x["serial"] == "SER0004")
        assert d4["state"] == "pending" and c.get(f"/api/admin/tenants/{tid}/sites").json()[0]["auto_adopt"] is False
        # jednoduchá (ne tovární) konfigurace: automat se zeptá, ručně schválená by šla rovnou
        assert c.put(f"/api/admin/tenants/{tid}/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        adoptflow.step(db, settings, box, tid, did)
        inventory.store(db, tid, did, copy.deepcopy(INV), [])
        assert adoptflow.step(db, settings, box, tid, did) == "needs_confirm"
    finally:
        drop_db(name)


def test_monitor_role_follows_model():
    """„Jen sledovat“ nedělá ze všeho bránu: role podle modelu, brána je v lokalitě jedna."""
    from mtcontroller.services import role_for_model as r

    assert r("CRS326-24G-2S+", False) == "switch" and r("CSS610-8G-2S+", True) == "switch"
    assert r("cAP ax", False) == "ap" and r("RBcAPGi-5acD2nD", False) == "ap" and r("wAP ac", True) == "ap"
    assert r("RB5009UG+S+", False) == "gateway" and r("RB5009UG+S+", True) == "switch"
    assert r("CCR2004-16G-2S+", False) == "gateway" and r("hEX S", True) == "switch"
    assert r("hAP ax^2", False) == "gateway" and r("hAP ax^2", True) == "ap"
    assert r("LHG 5", False) == "ptp" and r("RBLHG-5nD", True) == "ptp" and r("SXTsq 5 ac", False) == "ptp"
    # kódy modelů, jak je hlásí /system routerboard
    assert r("RB960PGS", False) == "gateway" and r("RB960PGS", True) == "switch"          # hEX PoE
    assert r("C52iG-5HaxD2HaxD", True) == "ap" and r("RBD52G-5HacD2HnD", False) == "gateway"  # hAP ax2, hAP ac2
    assert r("cAPGi-5HaxD2HaxD", False) == "ap" and r("RBwAPG-5HacD2HnD", True) == "ap"
    assert r(None, False) == "unknown" and r("neco", True) == "unknown"


def test_monitor_approve_sets_role_by_model():
    from helpers import drop_db
    from test_flow import _login

    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        role = lambda: next(d["role"] for d in c.get(base + "/devices").json() if d["id"] == sw)  # noqa: E731
        for model, has_gw, want in (("CRS326-24G-2S+", False, "switch"), ("cAP ax", False, "ap"),
                                    ("RB5009UG+S+", False, "gateway"), ("RB5009UG+S+", True, "switch")):
            with operator_scope(db) as tx:
                tx.execute("UPDATE device SET state = 'pending', site_id = NULL, role = 'unknown', model = %(m)s WHERE id = %(d)s",
                           {"m": model, "d": sw})
            if has_gw:
                from test_modules import _adopted

                gw = _adopted(db, box, tid, sid, "GW-X", "10.200.1.9", "gw")
                with operator_scope(db) as tx:
                    tx.execute("UPDATE device SET role = 'gateway' WHERE id = %(d)s", {"d": gw})
            r = c.post(base + f"/devices/{sw}/approve", json_body={"site_id": sid, "mode": "monitor"})
            assert r.status_code == 200, r.text
            assert role() == want, (model, has_gw, role())
    finally:
        drop_db(name)
