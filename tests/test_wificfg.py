"""Managed mode F5b: Wi-Fi via CAPsMAN – SSIDs, radios, channel plan, CAP on the AP, passphrases only encrypted."""

import copy
import re

import pytest

from mtcontroller import intent, routeros, switchcfg, wificfg
from test_routeros import _balanced
from test_switchcfg import INTENT, INV, _managed_inv

AP_INV = dict(copy.deepcopy(INV),
              wifi_radios=[{"interface": "wifi1", "radio-mac": "48:A9:8A:00:00:01", "bands": "5ghz-a,5ghz-n,5ghz-ac,5ghz-ax"},
                           {"interface": "wifi2", "radio-mac": "48:a9:8a:00:00:02", "bands": "2ghz-g,2ghz-n,2ghz-ax"}],
              wifi=[{"name": "wifi1", "default-name": "wifi1"}, {"name": "wifi2", "default-name": "wifi2"}],
              wifi_monitor=[{"name": "wifi1", "channel": "5500/ax/Ceee"}],
              wifi_cap={"enabled": "false", "discovery-interfaces": "", "caps-man-names": "", "lock-to-caps-man": "false"})

SSIDS = [
    {"id": "0b9a3c1e-0000-4000-8000-000000000001", "ssid": "Firma", "vlan_id": 10, "bands": "2.4,5",
     "isolation": False, "ft": True, "enabled": True},
    {"id": "0b9a3c1e-0000-4000-8000-000000000002", "ssid": "Hoste", "vlan_id": 20, "bands": "2.4,5",
     "isolation": True, "ft": True, "enabled": True},
    {"id": "0b9a3c1e-0000-4000-8000-000000000003", "ssid": "IoT", "vlan_id": 10, "bands": "2.4",
     "isolation": False, "ft": False, "enabled": True},
]
POLICY = {"country": "Czech Republic", "dfs": True, "max_width": 80}


def test_radios_and_support():
    r = wificfg.radios(AP_INV)
    assert r == [{"interface": "wifi1", "mac": "48:A9:8A:00:00:01", "band": "5", "std": "5ghz-ax"},
                 {"interface": "wifi2", "mac": "48:A9:8A:00:00:02", "band": "2.4", "std": "2ghz-ax"}]
    assert wificfg.supports_wifi(AP_INV) is True
    assert wificfg.supports_wifi({"wireless": [{"name": "wlan1"}]}) is False
    assert wificfg.supports_wifi(INV) is None
    ac = {"wifi_radios": [{"interface": "wifi1", "radio-mac": "AA:00:00:00:00:01", "bands": "5ghz-a,5ghz-n,5ghz-ac"}]}
    assert wificfg.radios(ac)[0]["std"] == "5ghz-ac"


def _aps():
    a = [{"id": "d1", "identity": "AP-chodba"}, {"id": "d2", "identity": "AP-sklad"}]
    inv2 = copy.deepcopy(AP_INV)
    inv2["wifi_radios"][0]["radio-mac"] = "48:A9:8A:00:00:11"
    inv2["wifi_radios"][1]["radio-mac"] = "48:A9:8A:00:00:12"
    inv2["wifi_monitor"] = [{"name": "wifi1", "channel": "5500/ax/Ceee"}]
    return a, {"d1": AP_INV, "d2": inv2}


def test_manager_script():
    aps, invs = _aps()
    m = wificfg.manager(SSIDS, wificfg.site_radios(aps, invs), POLICY, host_has_radios=False)
    s = m["script"]
    assert m["blockers"] == [] and len(m["radios"]) == 4
    s.encode("ascii")
    assert _balanced(s)
    # passphrases only as a token, FT/over-DS only where enabled, guests isolated
    assert "passphrase=MTCPSK0b9a3c1e000040008000000000000001 ft=yes ft-over-ds=yes" in s
    assert "passphrase=MTCPSK0b9a3c1e000040008000000000000003 ft=no" in s
    # VLAN is not handled by the datapath (ac cannot do it) – only isolation; the script on the AP puts the interface into the VLAN
    assert 'name="mtc-dp2" client-isolation=yes' in s and "vlan-id" not in s
    assert m["config_map"]["mtc-s2"] == SSIDS[1]["id"] and m["config_map"]["mtc-r-48a98a000001"] == SSIDS[0]["id"]
    # every radio: channel + master configuration + provisioning; 5 GHz without IoT, 2.4 GHz with three SSIDs
    assert s.count("/interface wifi provisioning add") == 4
    assert 'radio-mac=48:A9:8A:00:00:01 action=create-dynamic-enabled master-configuration="mtc-r-48a98a000001" slave-configurations="mtc-s2"' in s
    assert 'master-configuration="mtc-r-48a98a000002" slave-configurations="mtc-s2,mtc-s3"' in s
    assert 'band=5ghz-ax width=20/40/80mhz frequency=' in s and "band=2ghz-ax width=20mhz frequency=" in s
    # two APs in 5 GHz do not get the same channel
    f5 = re.findall(r"band=5ghz-ax width=\S+ frequency=(\d+)", s)
    assert len(set(f5)) == 2
    assert s.index("remove [find comment=\"mtc\"]") < s.index("steering add") < s.index("steering=\"mtc-steer\"")
    assert "capsman set enabled=yes interfaces=bridge" in s and 'country="Czech Republic"' in s
    assert "caps-man-addresses=127.0.0.1" not in s


def test_manager_limits_and_dfs():
    aps, invs = _aps()
    rad = wificfg.site_radios(aps, invs)
    many = [dict(SSIDS[0], id=f"0b9a3c1e-0000-4000-8000-0000000001{i:02d}", ssid=f"S{i}") for i in range(9)]
    assert any("nejvýš 8" in b for b in wificfg.manager(many, rad, POLICY, host_has_radios=False)["blockers"])
    m = wificfg.manager(many[:5], rad, POLICY, host_has_radios=False)
    assert m["blockers"] == [] and any("nad 4" in n for n in m["notes"])
    assert wificfg.manager([], [], POLICY, host_has_radios=False)["blockers"]
    aps, invs = _aps()
    m = wificfg.manager(SSIDS, wificfg.site_radios(aps, invs), dict(POLICY, dfs=False), host_has_radios=True)
    assert "skip-dfs-channels=all" in m["script"] and "caps-man-addresses=127.0.0.1" in m["script"]
    for f in re.findall(r"band=5ghz-ax width=\S+ frequency=(\d+)", m["script"]):
        assert int(f) < 5250  # without DFS only 36–48
    m = wificfg.manager(SSIDS, wificfg.site_radios(aps, invs), dict(POLICY, max_width=20), host_has_radios=False)
    assert "width=20/40/80mhz" not in m["script"]


def test_fill_secrets():
    s = 'passphrase=MTCPSK0b9a3c1e000040008000000000000001 ft=yes'
    out = wificfg.fill_secrets(s, lambda h: 'tajne"heslo$1' if h.endswith("1") else None)
    assert out == 'passphrase="tajne\\"heslo\\$1" ft=yes'
    with pytest.raises(ValueError):
        wificfg.fill_secrets(s, lambda h: None)


def test_ssid_validation():
    v = intent.validate_ssid({"ssid": "Firma", "vlan_id": 10, "psk": "heslo123"}, {10}, True)
    assert v["bands"] == "2.4,5" and v["ft"] is True
    assert intent.validate_ssid({"ssid": "Firma", "vlan_id": 10}, {10}, False)["psk"] is None
    for bad in ({"ssid": "Firma", "vlan_id": 10}, {"ssid": "Firma", "vlan_id": 30, "psk": "heslo123"},
                {"ssid": "Kavárna", "vlan_id": 10, "psk": "heslo123"}, {"ssid": "x" * 33, "vlan_id": 10, "psk": "heslo123"},
                {"ssid": "Firma", "vlan_id": 10, "psk": "kratke"}, {"ssid": "Firma", "vlan_id": 10, "psk": "heslo123", "bands": "6"}):
        with pytest.raises(intent.IntentError):
            intent.validate_ssid(bad, {10}, True)
    assert intent.validate_wifi({})["country"] == "Czech Republic"
    with pytest.raises(intent.IntentError):
        intent.validate_wifi({"max_width": 160})


def test_ap_role_model():
    m = switchcfg.build(AP_INV, INTENT, {}, role="ap", cap_manager="SW-core")
    assert m["blockers"] == [] and m["role"] == "ap" and m["cap"] == {"manager": "SW-core"}
    body = switchcfg.config_body(m)
    assert 'wifi cap set enabled=yes discovery-interfaces=bridge caps-man-names="SW-core" lock-to-caps-man=yes' in body
    assert "configuration.manager=capsman disabled=no" in body and "slaves-static=yes" in body
    assert any("bez CAPsMAN" in b or "CAPsMAN" in b for b in switchcfg.build(AP_INV, INTENT, {}, role="ap")["blockers"])
    assert any("wireless" in b for b in switchcfg.build(dict(INV, wireless=[{"name": "wlan1"}]), INTENT, {}, role="ap",
                                                       cap_manager="X")["blockers"])
    assert any("nemá Wi-Fi" in b for b in switchcfg.build(INV, INTENT, {}, role="ap", cap_manager="X")["blockers"])
    assert "CAPsMAN" in switchcfg.classify(AP_INV, "ap")["removed"][-1]


def test_reconcile_cap():
    inv = _managed_inv()
    inv.update({k: AP_INV[k] for k in ("wifi_radios", "wifi", "wifi_cap")})
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, role="ap", cap_manager="SW-core"))
    assert r["changes"] == ["CAP → CAPsMAN SW-core"] and r["additive"] is False
    assert 'caps-man-names="SW-core"' in r["apply"] and "enabled=no" in r["revert"]
    inv["wifi_cap"] = {"enabled": "true", "discovery-interfaces": "bridge", "caps-man-names": "SW-core", "lock-to-caps-man": "true"}
    # after a reset the radios are run by "local" → CAPsMAN would not take them over
    assert switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, role="ap", cap_manager="SW-core"))["changes"] == [
        "CAP → CAPsMAN SW-core"]
    for w in inv["wifi"]:
        w["configuration.manager"] = "capsman"
    assert switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, role="ap", cap_manager="SW-core"))["changes"] == []
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, role="switch"))
    assert r["changes"] == ["CAP vypnout (role switch)"]
    for x in (r["apply"], r["revert"]):
        assert _balanced(x)
        x.encode("ascii")


# --- flow via the API and check-in -------------------------------------------------------------------------

def _wifi_env():
    from test_modules import _adopted, _env

    from mtcontroller import inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid = _env()
    host = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "SW-core")
    ap = _adopted(db, box, tid, sid, "AP1", "10.200.1.3", "AP-chodba")
    inventory.store(db, tid, host, copy.deepcopy(_managed_inv()), [])
    inventory.store(db, tid, ap, copy.deepcopy(AP_INV), [])
    return db, name, settings, box, app, tid, sid, host, ap, operator_scope


def test_wifi_flow():
    from helpers import drop_db
    from test_flow import _device_post, _drain_until, _login
    from test_switchcfg import INTENT_RAW

    db, name, settings, box, app, tid, sid, host, ap, operator_scope = _wifi_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        S = base + f"/sites/{sid}"
        assert c.put(S + "/intent", json_body=INTENT_RAW).status_code == 200
        # an AP without CAPsMAN in the intent: the AP role has a blocker
        assert c.put(base + f"/devices/{ap}/intent", json_body={"role": "ap"}).status_code == 200
        pv = c.get(base + f"/devices/{ap}/takeover").json()
        assert pv["model"]["role"] == "ap" and any("CAPsMAN" in b for b in pv["blockers"]) and pv["wifi"] is True
        # CAPsMAN only on a managed device
        r = c.put(S + "/intent", json_body=dict(INTENT_RAW, wifi={"capsman_device_id": host}))
        assert r.status_code == 400 and "řízeném" in r.json()["detail"]
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET managed_at = now(), role = 'switch' WHERE id = %(h)s", {"h": host})
        assert c.put(S + "/intent", json_body=dict(INTENT_RAW, wifi={"capsman_device_id": host})).status_code == 200
        # saving networks without wifi must not forget CAPsMAN
        assert c.put(S + "/intent", json_body=INTENT_RAW).json()["intent"]["wifi"]["capsman_device_id"] == host
        pv = c.get(base + f"/devices/{ap}/takeover").json()
        assert pv["blockers"] == [] and pv["model"]["cap"] == {"manager": "SW-sklad"} and pv["capsman"] == "SW-sklad", pv.get("blockers")
        # SSID: passphrase mandatory, only encrypted, listing without the passphrase
        assert c.post(S + "/ssids", json_body={"ssid": "Firma", "vlan_id": 10}).status_code == 400
        r = c.post(S + "/ssids", json_body={"ssid": "Firma", "vlan_id": 10, "psk": "Tajne-heslo-123"})
        assert r.status_code == 201, r.text
        fid = r.json()["id"]
        assert c.post(S + "/ssids", json_body={"ssid": "Firma", "vlan_id": 20, "psk": "jine-heslo"}).status_code == 400
        assert c.post(S + "/ssids", json_body={"ssid": "Hoste", "vlan_id": 20, "psk": "hoste-2026", "isolation": True}).status_code == 201
        assert c.put(S + f"/ssids/{fid}", json_body={"ssid": "Firma", "vlan_id": 10, "ft": False}).status_code == 200
        v = c.get(S + "/intent").json()
        assert [x["ssid"] for x in v["ssids"]] == ["Firma", "Hoste"] and "Tajne-heslo" not in str(v) and all(x["has_psk"] for x in v["ssids"])
        assert next(x for x in v["ssids"] if x["ssid"] == "Firma")["ft"] is False
        with operator_scope(db) as tx:
            raw = tx.fetchone("SELECT psk_ciphertext FROM site_ssid WHERE id = %(i)s", {"i": fid})["psk_ciphertext"]
            audit = str(tx.fetchall("SELECT before, after FROM audit_log WHERE action LIKE 'site.ssid%%'"))
        assert b"Tajne-heslo-123" not in bytes(raw) and "Tajne-heslo-123" not in audit
        # a network used by an SSID cannot be removed from the intent
        less = dict(INTENT_RAW, networks=[n for n in INTENT_RAW["networks"] if n["vlan_id"] != 20])
        assert "Wi-Fi" in c.put(S + "/intent", json_body=less).json()["detail"]
        # AP taken over as AP + switch
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET managed_at = now(), role = 'ap' WHERE id = %(a)s", {"a": ap})
        w = c.get(S + "/wifi/preview").json()
        assert w["blockers"] == [] and len(w["radios"]) == 2 and "host_inv" not in w
        r = c.post(S + "/wifi/plan", json_body={})
        assert r.status_code == 201, r.text
        pid = r.json()["plan_id"]
        with operator_scope(db) as tx:
            script = tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": pid})["script"]
        assert "Tajne-heslo-123" not in script and "MTCPSK" in script
        r = c.post(base + f"/plans/{pid}/approve", json_body={})
        assert r.status_code == 200, r.text
        # delivery to the device with CAPsMAN: passphrases substituted, without tokens and without revert
        # (before it plans deployed right after saving networks and SSIDs wait in the queue)
        s = _drain_until(app, "key-SW1", f"id={r.json()['command_id']}&status")
        assert 'passphrase="Tajne-heslo-123" ft=no' in s and 'passphrase="hoste-2026" ft=yes' in s
        assert "MTCPSK" not in s and "mtc-revert" not in s
        cid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-SW1")
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT status::text AS s FROM config_plan WHERE id = %(i)s", {"i": pid})["s"] == "applied"
        # channel optimization: not possible without a measurement, after a scan it is pinned and deployed via CAPsMAN
        from mtcontroller import rogue

        o = c.get(S + "/wifi/optimize").json()
        assert len(o["items"]) == 2 and len(o["missing"]) == 1 and o["pinned"] is None, o
        r = c.post(S + "/wifi/optimize", json_body={})
        assert r.status_code == 400 and "měření" in r.json()["detail"]
        rogue.store(db, tid, sid, ap, [
            {"bssid": "11:22:33:44:55:01", "ssid": "Soused", "frequency": f, "signal": -45, "security": ""}
            for f in (5180, 5260, 2412, 2437)])
        o = c.get(S + "/wifi/optimize?lower_tx=0").json()
        assert o["missing"] == [] and o["aps"][0]["scanned_at"] and {i["new"]["channel"] for i in o["items"]} == {11, 100}, o
        r = c.post(S + "/wifi/optimize", json_body={"lower_tx": True})
        assert r.status_code == 201, r.text
        ow = r.json()["apply"]["wifi"]
        assert ow["result"] == "applying" and ow["plan_id"], r.json()["apply"]
        with operator_scope(db) as tx:
            sc = tx.fetchone("SELECT script FROM config_plan WHERE id = %(i)s", {"i": ow["plan_id"]})["script"]
            acts = [x["action"] for x in tx.fetchall("SELECT action FROM audit_log ORDER BY id")]
        assert "frequency=5500" in sc and "frequency=2462" in sc and "wifi.optimize" in acts
        w = c.get(S + "/wifi/preview").json()
        assert w["optimized_at"] and all(x["optimized"] for x in w["radios"])
        assert c.get(S + "/wifi/optimize").json()["pinned"]["radios"] == 2
        r = c.post(S + "/wifi/optimize", json_body={"action": "reset"})
        assert r.status_code == 201 and r.json()["reset"] is True
        assert c.post(S + "/wifi/optimize", json_body={"action": "reset"}).json()["reset"] is False
        assert c.get(S + "/wifi/preview").json()["optimized_at"] is None
        assert c.delete(S + f"/ssids/{fid}").status_code == 200
    finally:
        drop_db(name)


def test_ssid_isolated_between_tenants():
    """The SSID passphrase of another tenant cannot be substituted (RLS) nor moved (encryption context)."""
    from helpers import drop_db

    from mtcontroller import services, takeover
    from mtcontroller.db import tenant_scope

    db, name, settings, box, app, tid, sid, host, ap, operator_scope = _wifi_env()
    try:
        from test_switchcfg import INTENT_RAW

        takeover.set_site_intent(db, tid, sid, INTENT_RAW)
        out = takeover.save_ssid(db, box, tid, sid, {"ssid": "Firma", "vlan_id": 10, "psk": "Tajne-heslo-123"})
        hexid = out["id"].replace("-", "")
        other = services.create_tenant(db, settings, "Jina")
        with tenant_scope(db, other["id"]) as tx:
            assert takeover.ssid_psk(tx, box, hexid) is None
        with tenant_scope(db, tid) as tx:
            assert takeover.ssid_psk(tx, box, hexid) == "Tajne-heslo-123"
    finally:
        drop_db(name)


def test_cap_script_ascii():
    s = routeros.wrap_command("https://c/ack?id=1", "K", wificfg.cap_body("SW-core"), routeros.FetchOpts())
    assert _balanced(s)
    s.encode("ascii")


# --- AP groups, multiple passphrases, VLAN of radios on the AP by MAC ------------------------------------------------

def _grouped():
    aps, invs = _aps()
    rad = wificfg.site_radios(aps, invs)
    for r in rad:
        # d1 = cAP ax in the warehouse group, d2 = cAP ac without a group
        r["group"], r["chip"] = ("g-sklad", "ax") if r["device_id"] == "d1" else (None, "ac")
    ssids = [dict(SSIDS[0], groups=[]),
             dict(SSIDS[1], groups=["g-sklad"]),
             dict(SSIDS[2], id="0b9a3c1e-0000-4000-8000-000000000004", ssid="Zamestnanci", groups=[],
                  ppsk=[{"name": "Ucetni", "vlan_id": 30}, {"name": "Vyroba", "vlan_id": 40}])]
    return rad, ssids


def test_groups_and_ppsk():
    rad, ssids = _grouped()
    m = wificfg.manager(ssids, rad, POLICY, host_has_radios=False)
    s = m["script"]
    s.encode("ascii")
    assert _balanced(s) and m["blockers"] == []
    rows = {(r["device_id"], r["band"]): r for r in m["radios"]}
    # Hoste only in the warehouse group; multiple passphrases only on ax, ac skips it with a note
    assert rows[("d1", "5")]["ssids"] == ["Firma", "Hoste"]
    assert rows[("d1", "2.4")]["ssids"] == ["Firma", "Hoste", "Zamestnanci"]
    assert rows[("d2", "2.4")]["ssids"] == ["Firma"] and rows[("d2", "2.4")]["skipped"] == ["Zamestnanci"]
    assert any("umí jen ax" in n for n in m["notes"])
    # multi-passphrase: WPA2 only, every passphrase a token and its own VLAN; deletion before security
    assert 'multi-passphrase-group="mtc-mp3"' in s and "authentication-types=wpa2-psk passphrase=MTCPSK" in s
    assert 'passphrase=MTCMP0b9a3c1e000040008000000000000004X1 vlan-id=40' in s
    assert s.index("multi-passphrase remove") < s.index("security remove")
    filled = wificfg.fill_secrets(s, lambda h: "hlavni-heslo", lambda h, i: ["ucetni-heslo", "MTCPSK" + "0" * 32][i])
    assert '"ucetni-heslo" vlan-id=30' in filled and "MTCMP" not in filled
    # a passphrase that looks like a token is not rewritten again
    assert 'passphrase="MTCPSK' + "0" * 32 + '" vlan-id=40' in filled
    with pytest.raises(ValueError):
        wificfg.fill_secrets(s, lambda h: "hlavni-heslo")


def test_ssid_validation_groups_ppsk():
    base = {"ssid": "Firma", "vlan_id": 10, "psk": "heslo123", "groups": ["g-a"]}
    v = intent.validate_ssid(dict(base, ppsk=[{"name": "Ucetni", "vlan_id": 20, "psk": "ucetni-1"}]), {10, 20}, True, {"g-a"})
    assert v["groups"] == ["g-a"] and v["ppsk"] == [{"name": "Ucetni", "vlan_id": 20, "psk": "ucetni-1"}]
    assert intent.validate_ssid(base, {10}, True, {"g-a"})["ppsk"] is None
    for bad in (dict(base, groups=["g-x"]),
                dict(base, ppsk=[{"name": "A", "vlan_id": 20, "psk": "heslo123"}]),  # = the main passphrase
                dict(base, ppsk=[{"name": "A", "vlan_id": 20, "psk": "ucetni-1"}, {"name": "a", "vlan_id": 20, "psk": "ucetni-2"}]),
                dict(base, ppsk=[{"name": "A", "vlan_id": 99, "psk": "ucetni-1"}])):
        with pytest.raises(intent.IntentError):
            intent.validate_ssid(bad, {10, 20}, True, {"g-a"})
    w = intent.validate_wifi({"groups": [{"name": "Sklad"}, {"id": "g-kancl", "name": "Kancelář"}]})
    assert w["groups"][1] == {"id": "g-kancl", "name": "Kancelář"} and re.fullmatch(r"g-[0-9a-f]+", w["groups"][0]["id"])
    with pytest.raises(intent.IntentError):
        intent.validate_wifi({"groups": [{"name": "A"}, {"name": "a"}]})


HOST_INV = {"wifi": [
    # CAP interfaces on CAPsMAN: configuration → SSID, MAC as on the AP
    {"name": "cap-wifi1", "mac-address": "08:55:31:53:B9:2E", "configuration": "mtc-r-085531" "53b92e"},
    {"name": "cap-wifi3", "mac-address": "0a:55:31:53:b9:2e", "configuration": "mtc-s3"},
    {"name": "cap-wifi9", "mac-address": "AA:AA:AA:AA:AA:AA", "configuration": "mtc-s2"},
]}
CAP_AC = {"wifi": [{"name": "wifi1", "mac-address": "08:55:31:53:B9:2E"},
                   {"name": "wifi4", "mac-address": "0A:55:31:53:B9:2E", "master-interface": "wifi1"}],
          "scripts": [{"name": "mtc-wifi-vlan", "comment": "mtc-wifi:abc"}]}


def test_cap_table_by_mac():
    _, ssids = _grouped()
    by_id = {s["id"]: s for s in ssids}
    cmap = {"mtc-r-08553153b92e": ssids[0]["id"], "mtc-s2": ssids[1]["id"], "mtc-s3": ssids[2]["id"]}
    t = wificfg.cap_table(HOST_INV, CAP_AC, cmap, by_id)
    # the slave interface name (wifi3/wifi4) does not matter, only the MAC; a foreign AP is ignored
    assert t == [{"mac": "08:55:31:53:B9:2E", "ssid": "Firma", "pvid": 10, "tagged": []},
                 {"mac": "0A:55:31:53:B9:2E", "ssid": "Zamestnanci", "pvid": 10, "tagged": [30, 40]}]
    src = wificfg.cap_vlan_source(t)
    assert '"0A:55:31:53:B9:2E"="10|30,40"' in src and 'comment="mtc-wifi"' in src
    assert wificfg.installed_table_sha(CAP_AC) == "abc" and wificfg.installed_table_sha({}) is None
    body = wificfg.cap_vlan_body(t)
    assert f'comment="mtc-wifi:{wificfg.table_sha(t)}"' in body and "interval=20s" in body
    with pytest.raises(ValueError):
        wificfg.cap_vlan_source([{"mac": "x; /system reset", "pvid": 1, "tagged": []}])


def test_groups_ppsk_flow():
    """AP groups, multiple passphrases (encrypted, reveal with audit), CAPsMAN plan with passphrases, VLAN table on the AP."""
    from helpers import drop_db
    from test_flow import _device_post, _drain_until, _login
    from test_switchcfg import INTENT_RAW

    from mtcontroller import inventory, takeover

    db, name, settings, box, app, tid, sid, host, ap, operator_scope = _wifi_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        S = base + f"/sites/{sid}"
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET managed_at = now(), role = 'switch' WHERE id = %(h)s", {"h": host})
            tx.execute("UPDATE device SET managed_at = now(), role = 'ap' WHERE id = %(a)s", {"a": ap})
        wifi = {"capsman_device_id": host, "groups": [{"id": "g-sklad", "name": "Sklad"}]}
        assert c.put(S + "/intent", json_body=dict(INTENT_RAW, wifi=wifi)).status_code == 200
        ax = copy.deepcopy(AP_INV)
        ax["resource"] = dict(ax.get("resource") or {}, **{"board-name": "cAP ax", "architecture-name": "arm64"})
        ax["wifi"] = [{"name": "wifi1", "default-name": "wifi1", "mac-address": "48:A9:8A:00:00:01"},
                      {"name": "wifi7", "mac-address": "4A:A9:8A:00:00:01", "master-interface": "wifi1"}]
        inventory.store(db, tid, ap, ax, [])
        r = c.post(S + "/ssids", json_body={"ssid": "Firma", "vlan_id": 10, "psk": "Tajne-heslo-123", "groups": ["g-x"]})
        assert r.status_code == 400
        r = c.post(S + "/ssids", json_body={"ssid": "Firma", "vlan_id": 10, "psk": "Tajne-heslo-123", "groups": ["g-sklad"],
                                            "ppsk": [{"name": "Hoste", "vlan_id": 20, "psk": "hoste-heslo-1"}]})
        assert r.status_code == 201, r.text
        fid = r.json()["id"]
        lst = c.get(S + "/ssids").json()["ssids"]
        assert lst[0]["ppsk"] == [{"name": "Hoste", "vlan_id": 20}] and lst[0]["groups"] == ["g-sklad"]
        assert "hoste-heslo-1" not in str(lst)
        # editing without an item passphrase keeps the stored one; a new item needs a passphrase
        r = c.put(S + f"/ssids/{fid}", json_body={"ssid": "Firma", "vlan_id": 10, "groups": ["g-sklad"],
                                                  "ppsk": [{"name": "hoste", "vlan_id": 20}, {"name": "Novy", "vlan_id": 20}]})
        assert r.status_code == 400 and "Novy" in r.json()["detail"]
        r = c.put(S + f"/ssids/{fid}", json_body={"ssid": "Firma", "vlan_id": 10, "groups": ["g-sklad"],
                                                  "ppsk": [{"name": "Hoste", "vlan_id": 20}]})
        assert r.status_code == 200, r.text
        # the same as the main passphrase is not allowed even with the main passphrase kept
        r = c.put(S + f"/ssids/{fid}", json_body={"ssid": "Firma", "vlan_id": 10,
                                                  "ppsk": [{"name": "X", "vlan_id": 20, "psk": "Tajne-heslo-123"}]})
        assert r.status_code == 400
        rv = c.post(S + f"/ssids/{fid}/ppsk/reveal", json_body={}).json()["ppsk"]
        assert rv == [{"name": "Hoste", "vlan_id": 20, "psk": "hoste-heslo-1"}]
        with operator_scope(db) as tx:
            row = tx.fetchone("SELECT ppsk_ciphertext FROM site_ssid WHERE id = %(i)s", {"i": fid})
            aud = str(tx.fetchall("SELECT action, after FROM audit_log WHERE action LIKE 'site.ssid%%'"))
        assert b"hoste-heslo-1" not in bytes(row["ppsk_ciphertext"]) and "hoste-heslo-1" not in aud
        assert "site.ssid_ppsk_reveal" in aud
        # a VLAN used by a passphrase cannot be removed from the intent
        less = dict(INTENT_RAW, wifi=wifi, networks=[n for n in INTENT_RAW["networks"] if n["vlan_id"] != 20])
        assert c.put(S + "/intent", json_body=less).status_code == 400
        # AP without a group: the SSID of the Sklad group is not broadcast on it
        w = c.get(S + "/wifi/preview").json()
        assert all(r["ssids"] == [] for r in w["radios"]) or not w["radios"]
        assert c.post(S + "/ap-groups", json_body={"devices": [ap], "group": "g-nic"}).status_code == 400
        assert c.post(S + "/ap-groups", json_body={"devices": [ap], "group": "g-sklad"}).json()["moved"] == 1
        w = c.get(S + "/wifi/preview").json()
        assert w["blockers"] == [] and w["groups"] == wifi["groups"]
        r5 = next(r for r in w["radios"] if r["band"] == "5")
        assert r5["group"] == "g-sklad" and r5["chip"] == "ax" and r5["ssids"] == ["Firma"]
        pid = c.post(S + "/wifi/plan", json_body={}).json()["plan_id"]
        r = c.post(base + f"/plans/{pid}/approve", json_body={})
        assert r.status_code == 200
        s = _drain_until(app, "key-SW1", f"id={r.json()['command_id']}&status")
        assert '"hoste-heslo-1" vlan-id=20' in s and "MTCMP" not in s
        cid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-SW1")
        # CAPsMAN sees the AP interface (MAC) and its configuration → VLAN table on the AP
        with operator_scope(db) as tx:
            cmap = tx.fetchone("SELECT changes FROM config_plan WHERE id = %(i)s", {"i": pid})["changes"]["config_map"]
        cfg = next(k for k, v in cmap.items() if k.startswith("mtc-r-") and v == fid)
        hinv = copy.deepcopy(_managed_inv())
        hinv["wifi"] = [{"name": "cap-wifi1", "mac-address": "48:A9:8A:00:00:01", "configuration": cfg}]
        inventory.store(db, tid, host, hinv, [])
        assert takeover.sync_wifi_tables(db, settings, tid, sid) == 1
        assert takeover.sync_wifi_tables(db, settings, tid, sid) == 0  # already waiting in the queue
        with operator_scope(db) as tx:
            p = tx.fetchone("""SELECT status::text AS st, script, changes FROM config_plan WHERE device_id = %(a)s
                               AND module = 'wifitable'""", {"a": ap})
        assert p["st"] == "queued" and p["changes"]["table"] == [
            {"mac": "48:A9:8A:00:00:01", "ssid": "Firma", "pvid": 10, "tagged": [20]}]
        assert '"48:A9:8A:00:00:01"="10|20"' in p["script"].replace('\\"', '"')
        # delivery to the AP; after success the same table is not planned again until the inventory sees it
        s = _drain_until(app, "key-AP1", "mtc-wifi-vlan")
        cid = int(re.search(r"ack\\\?id=(\d+)", s).group(1))
        _device_post(app, f"/api/checkin/ack?id={cid}&status=done", "key-AP1")
        assert takeover.sync_wifi_tables(db, settings, tid, sid) == 0
        # deleting the group: AP and SSID return to "all APs"
        # Wi-Fi settings without the groups key do not delete groups
        assert c.put(S + "/intent", json_body=dict(INTENT_RAW, wifi={"capsman_device_id": host})).json()["intent"]["wifi"]["groups"]
        assert c.put(S + "/intent", json_body=dict(INTENT_RAW, wifi={"capsman_device_id": host, "groups": []})).status_code == 200
        lst = c.get(S + "/ssids").json()["ssids"]
        assert lst[0]["groups"] == []
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT ap_group FROM device_intent WHERE device_id = %(a)s", {"a": ap})["ap_group"] is None
            acts = {r["action"] for r in tx.fetchall("SELECT action FROM audit_log")}
        assert {"device.ap_group", "site.ssid", "plan.create"} <= acts
    finally:
        drop_db(name)


def test_manager_tx_power_and_steering_toggle():
    """Balanced power: 2 APs → 5 GHz 20 dBm, 2.4 GHz 6 dB lower; auto = without tx-power; steering can be turned off."""
    aps, invs = _aps()
    rad = wificfg.site_radios(aps, invs)
    m = wificfg.manager(SSIDS, rad, POLICY, host_has_radios=False)
    s = m["script"]
    assert s.count("tx-power=20") == 2 and s.count("tx-power=14") == 2
    assert all(r["tx_power"] in (14, 20) and r["tx_reason"] for r in m["radios"])
    m = wificfg.manager(SSIDS, rad, dict(POLICY, tx_power="auto", steering=False), host_has_radios=False)
    assert "tx-power=" not in m["script"] and "steering add" not in m["script"]
    assert 'steering remove [find comment="mtc"]' in m["script"]  # old steering gone
    assert _balanced(m["script"])
