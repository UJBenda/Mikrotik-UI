"""Manual changes (B10): records to decide, backups from before and after, accept into the intent or revert."""
import copy
import time

from helpers import drop_db, make_managed
from test_flow import PASSWORD, _login
from test_switchcfg import INTENT, INTENT_RAW, _managed_inv, _takeover_env

from mtcontroller import auth, backup, devbackup, inventory, switchcfg
from mtcontroller.db import operator_scope, tenant_scope


def _hist(rows):
    return {"clock": {"date": time.strftime("%Y-%m-%d"), "time": time.strftime("%H:%M:%S")},
            "history": {"rows": rows, "api_user": "mtc"}}


def _h(i, by, ago, redo, undo="", action="bridge port changed"):
    return {".id": f"*{i:X}", "by": by, "action": action, "redo": redo, "undo": undo,
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - ago))}


def _changed():
    """After the takeover somebody moved ether2 to the guests and touched the uplink."""
    inv = _managed_inv()
    for b in inv["bridge_ports"]:
        if b["interface"] == "ether2":
            b["pvid"] = "20"
        if b["interface"] == "ether1":
            b["pvid"] = "20"
    for v in inv["bridge_vlans"]:
        u = [x for x in v["untagged"].split(",") if x and x != "ether2"]
        if v["vlan-ids"] == "20":
            u.append("ether2")
        v["untagged"] = ",".join(u)
    return inv


def test_reconcile_names_the_ports_and_every_port_can_be_described():
    inv = _changed()
    model = switchcfg.build(inv, INTENT, {}, model_name="CRS326")
    r = switchcfg.reconcile(inv, model)
    assert {"ether1", "ether2"} <= set(r["ports"]) and "ether4" not in r["ports"]
    found = switchcfg.ports_as_is(inv, INTENT, model, every=True)
    assert found["ether2"]["exception"] == {"mode": "access", "vlan": 20} and found["ether2"]["model"] == "access VLAN 10"
    assert "ether1" not in found                       # the uplink is never taken as it is
    # a port that already has an exception and was changed by hand: only with `every`
    dev = {"ports": {"ether2": {"mode": "access", "vlan": 10}}}
    model = switchcfg.build(inv, INTENT, dev, model_name="CRS326")
    assert "ether2" not in switchcfg.ports_as_is(inv, INTENT, model)
    assert switchcfg.ports_as_is(inv, INTENT, model, every=True)["ether2"]["exception"] == {"mode": "access", "vlan": 20}


def test_record_backups_decision_and_log():
    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        dev = base + f"/devices/{sw}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        inventory.store(db, tid, sw, _managed_inv(), [])
        make_managed(db, sw)
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET backup_enabled = true WHERE id = %(d)s", {"d": sw})
        b1 = backup.store(db, box, tid, sw, "# a by RouterOS 7.24\n/interface bridge port set ether2 pvid=10\n")
        v = c.get(dev + "/manual").json()
        assert v == {"managed": True, "drift": None, "open": [], "decided": []}

        # somebody changes the device in WinBox; the controller's own write is not a record
        rows = [_h(1, "kdvorak", 0, "/interface bridge port set ether2 pvid=20", "/interface bridge port set ether2 pvid=10"),
                _h(2, "kdvorak", 0, '/snmp set enabled=yes community="tajne"'), _h(3, "mtc", 0, "/ip service set www disabled=yes")]
        inventory.store(db, tid, sw, {**_changed(), **_hist(rows)}, [])
        v = c.get(dev + "/manual").json()
        assert len(v["open"]) == 1 and v["decided"] == []
        rec = v["open"][0]
        assert rec["who"] == "kdvorak" and rec["n"] == 2 and rec["backup_before"] == b1["id"] and rec["backup_after"] is None
        assert "tajne" not in str(rec["commands"]) and "community=***" in str(rec["commands"])
        assert [a["key"] for a in v["drift"]["accept"]] == ["ether2"] and v["drift"]["accept"][0]["now"] == "access VLAN 20"
        assert v["drift"]["rest"] == ["ether1: pvid 20 → 99"] and len(v["drift"]["changes"]) > 1
        assert v["drift"]["danger"] and v["drift"]["danger"][0]["change"] == "ether1: pvid 20 → 99"
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT backup_at FROM device WHERE id = %(d)s", {"d": sw})["backup_at"] is None  # asked for
        # the backup after the change is linked and both are pinned: the retention does not prune them
        b2 = backup.store(db, box, tid, sw, "# a by RouterOS 7.24\n/interface bridge port set ether2 pvid=20\n")
        b3 = backup.store(db, box, tid, sw, "# a by RouterOS 7.24\n/interface bridge port set ether2 pvid=20\n/x\n")
        with tenant_scope(db, tid) as tx:
            devbackup.prune(tx, sw, {**devbackup.DEFAULT, "keep": 1})
            left = [r["id"] for r in tx.fetchall("SELECT id FROM device_backup ORDER BY id")]
            pins = tx.fetchall("SELECT id FROM device_backup WHERE pinned_until > now() + interval '399 days' ORDER BY id")
        assert left == [b1["id"], b2["id"], b3["id"]] and [p["id"] for p in pins] == [b1["id"], b2["id"]]
        assert c.get(dev + "/manual").json()["open"][0]["backup_after"] == b2["id"]
        ch = next(i for i in c.get(dev + "/changes").json()["items"] if i["source"] == "outside")
        assert ch["open"] is True and ch["decision"] is None

        # acknowledging is not enough while the device differs from the intent; the uplink cannot be accepted
        r = c.post(base + f"/manual-changes/{rec['id']}/ack", json_body={})
        assert r.status_code == 400 and "liší od záměru" in r.json()["detail"]
        r = c.post(dev + "/manual/decide", json_body={"ports": ["ether1"]})
        assert r.status_code == 400 and "ether1" in r.json()["detail"]
        # a technician sees the records but does not decide
        with operator_scope(db) as tx:
            other = auth.create_user(tx, "tech@firma.cz", PASSWORD)
            tx.execute("INSERT INTO role_binding (user_id, role, tenant_id) VALUES (%(u)s, 'technician', %(t)s)", {"u": other, "t": tid})
        from mtcontroller.web import admin as _admin
        _admin._attempts.clear()
        c2 = _login(app, "tech@firma.cz")
        assert len(c2.get(dev + "/manual").json()["open"]) == 1
        assert c2.post(dev + "/manual/decide", json_body={"ports": ["ether2"]}).status_code in (403, 404)
        assert c2.post(base + f"/manual-changes/{rec['id']}/ack", json_body={}).status_code in (403, 404)

        # ether2 stays as it is (into the intent), the uplink goes back by a plan that waits for approval
        r = c.post(dev + "/manual/decide", json_body={"ports": ["ether2"], "note": "  tiskárna přesunuta\n do hostů "})
        assert r.status_code == 200, r.text
        out = r.json()
        assert out["decision"] == "mixed" and out["accepted"] == ["ether2"] and out["reverted"] == ["ether1: pvid 20 → 99"]
        assert out["records"] == 1 and out["danger"][0]["change"] == "ether1: pvid 20 → 99"
        with operator_scope(db) as tx:
            di = tx.fetchone("SELECT ports FROM device_intent WHERE device_id = %(d)s", {"d": sw})
            pl = tx.fetchone("SELECT status::text AS s, script FROM config_plan WHERE id = %(i)s", {"i": out["plan_id"]})
            au = tx.fetchone("SELECT after, user_id FROM audit_log WHERE action = 'manual.decide'")
            row = tx.fetchone("SELECT decision, note, decided_by, detail FROM config_change WHERE id = %(i)s", {"i": rec["id"]})
        assert di["ports"]["ether2"] == {"mode": "access", "vlan": 20}
        assert pl["s"] == "draft" and "ether2" not in pl["script"] and "pvid=99" in pl["script"]
        assert au["after"]["decision"] == "mixed" and au["after"]["note"] == "tiskárna přesunuta do hostů" and au["user_id"]
        assert row["decision"] == "mixed" and row["decided_by"] and row["detail"]["plan_id"] == out["plan_id"]
        v = c.get(dev + "/manual").json()
        assert v["open"] == [] and v["decided"][0]["decision"] == "mixed" and v["decided"][0]["decided_by"] == "admin@example.cz"
        # a decision is written once
        r = c.post(base + f"/manual-changes/{rec['id']}/ack", json_body={})
        assert r.status_code == 400 and "už bylo rozhodnuto" in r.json()["detail"]

        # the log across the customer: filters and the state of the revert plan
        lg = c.get(base + "/manual-changes").json()
        assert lg["open"] == 0 and lg["who"] == ["kdvorak"] and lg["keep_days"] == 400 and lg["devices"][0][0] == sw
        it = lg["items"][0]
        assert it["device"] == "SW-sklad" and it["managed"] is True and it["plan_status"] == "draft" and it["decision"] == "mixed"
        assert c.get(base + "/manual-changes?state=open").json()["items"] == []
        assert len(c.get(base + "/manual-changes?who=kdvorak&q=snmp&state=decided").json()["items"]) == 1
        assert c.get(base + "/manual-changes?who=nikdo").json()["items"] == []
        assert c.get(base + f"/manual-changes?device={sw}&days=7").json()["items"][0]["id"] == rec["id"]
        assert c.get(base + "/manual-changes?device=nesmysl").status_code == 404
    finally:
        drop_db(name)


def test_monitored_device_only_acknowledges_and_rebuild_lists_what_goes_away():
    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        dev = base + f"/devices/{sw}"
        assert c.put(base + f"/sites/{sid}/intent", json_body=INTENT_RAW).status_code == 200
        inv = copy.deepcopy(inventory_of(db, sw))
        inventory.store(db, tid, sw, {**inv, **_hist([_h(1, "admin", 120, "/system scheduler add name=noc on-event=x")])}, [])
        v = c.get(dev + "/manual").json()
        assert v["managed"] is False and v["drift"] is None and len(v["open"]) == 1
        rid = v["open"][0]["id"]
        assert c.post(dev + "/manual/decide", json_body={"ports": []}).status_code == 400
        # the takeover preview: this change is not in the clean configuration
        pv = c.get(dev + "/takeover").json()
        assert [x["id"] for x in pv["manual_lost"]] == [rid] and pv["manual_lost"][0]["commands"][0]["text"].startswith("/system scheduler")
        r = c.post(base + f"/manual-changes/{rid}/ack", json_body={"note": "noční úloha, domluveno"})
        assert r.status_code == 200, r.text
        v = c.get(dev + "/manual").json()
        assert v["open"] == [] and v["decided"][0]["decision"] == "ack" and v["decided"][0]["note"] == "noční úloha, domluveno"
        # acknowledged does not mean kept: the rebuild still lists it
        assert [x["id"] for x in c.get(dev + "/takeover").json()["manual_lost"]] == [rid]
        with operator_scope(db) as tx:
            au = tx.fetchone("SELECT after FROM audit_log WHERE action = 'manual.ack'")
        assert au["after"] == {"change_id": rid, "note": "noční úloha, domluveno"}
        assert c.post(base + "/manual-changes/999999/ack", json_body={}).status_code == 404
    finally:
        drop_db(name)


def test_change_during_the_controllers_own_command_is_not_a_record_to_decide():
    """A script run by the check-in is in the device history under the owner of the scheduler (a human name)."""
    db, name, settings, box, app, tid, sid, sw = _takeover_env()
    try:
        c = _login(app)
        base = f"/api/admin/tenants/{tid}"
        with operator_scope(db) as tx:
            cid = tx.fetchone("""INSERT INTO device_command (tenant_id, device_id, kind, status, sent_at, finished_at)
                                 VALUES (%(t)s, %(d)s, 'accounts', 'done', now() - make_interval(secs => 20), now())
                                 RETURNING id""", {"t": tid, "d": sw})["id"]
        inv = inventory_of(db, sw)
        rows = [_h(2, "admin", 5, "/user add name=kdvorak group=full", action="user added"),
                _h(1, "admin", 3600, "/ip dns set servers=1.1.1.1", action="dns changed")]
        inventory.store(db, tid, sw, {**inv, **_hist(rows)}, [])
        v = c.get(base + f"/devices/{sw}/manual").json()
        assert [r["summary"] for r in v["open"]] == ["dns changed"] and v["decided"] == []       # an hour ago: by hand
        items = {i["summary"]: i for i in c.get(base + "/manual-changes").json()["items"]}
        own = items["user added"]
        assert own["decision"] == "own" and own["detail"] == {"command_id": cid, "kind": "accounts"} and own["decided_by"] is None
        assert items["dns changed"]["decision"] is None
        # it is still in the log and cannot be decided again
        assert c.post(base + f"/manual-changes/{own['id']}/ack", json_body={}).status_code == 400
    finally:
        drop_db(name)


def inventory_of(db, device_id):
    with operator_scope(db) as tx:
        return inventory.load(tx, device_id)
