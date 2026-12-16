"""Checking plan commands against the console dictionary (cmdcheck.py)."""
from __future__ import annotations

from mtcontroller import cmdcheck

# reduced console tree: path → {name: node-type}
TREE = {
    (): {"ip": "dir", "interface": "dir", "system": "dir", "routing": "dir"},
    ("ip",): {"address": "path", "route": "path", "firewall": "dir", "cloud": "path"},
    ("ip", "address"): {"add": "cmd", "set": "cmd", "remove": "cmd", "print": "cmd"},
    ("ip", "address", "add"): {"address": "arg", "interface": "arg", "comment": "arg", "disabled": "arg"},
    ("ip", "address", "set"): {"address": "arg", "interface": "arg", "comment": "arg", "numbers": "arg"},
    ("ip", "address", "remove"): {"numbers": "arg"},
    ("ip", "route"): {"add": "cmd", "remove": "cmd", "enable": "cmd", "disable": "cmd"},
    ("ip", "route", "add"): {"dst-address": "arg", "gateway": "arg", "distance": "arg", "comment": "arg", "blackhole": "arg"},
    ("ip", "route", "remove"): {"numbers": "arg"},
    ("ip", "route", "disable"): {"numbers": "arg"},
    ("ip", "firewall"): {"filter": "path", "nat": "path"},
    ("ip", "firewall", "filter"): {"add": "cmd", "remove": "cmd"},
    ("ip", "firewall", "filter", "add"): {"chain": "arg", "action": "arg", "comment": "arg", "place-before": "arg",
                                          "protocol": "arg", "dst-port": "arg"},
    ("system",): {"script": "path", "scheduler": "path"},
    ("system", "script"): {"add": "cmd", "run": "cmd"},
    ("system", "script", "add"): {"name": "arg", "source": "arg", "policy": "arg", "comment": "arg"},
    ("system", "script", "run"): {"number": "arg"},
}


def _kids(path):
    return TREE.get(tuple(path))


def test_statements_and_blocks():
    src = '''{
:local x "a;b"
/ip address add address=10.0.0.1/24 interface="ether 1" comment="mtc; x"
:if ([:len [/ip route find where comment="a b"]] = 0) do={ /ip route add dst-address=0.0.0.0/0 gateway=1.1.1.1 }
:do { /system script run mtc-x } on-error={}
# komentář
/ip firewall filter add chain=input \\
  action=accept comment="mtc-fw: x" place-before=[find comment="mtc-fw: input vychozi zakaz"]
}'''
    st = cmdcheck.statements(src)
    cmds = [s for s in st if s[0].startswith("/")]
    assert ["/ip", "address", "add", "address=10.0.0.1/24", 'interface="ether 1"', 'comment="mtc; x"'] in cmds
    assert ["/ip", "route", "add", "dst-address=0.0.0.0/0", "gateway=1.1.1.1"] in cmds
    assert ["/system", "script", "run", "mtc-x"] in cmds
    assert any(s[:4] == ["/ip", "firewall", "filter", "add"] and s[-1].startswith("place-before=[") for s in cmds)
    r = cmdcheck.check_script(src, _kids, "změna")
    assert r["errors"] == [] and r["ok"] == 4 and r["unknown"] == 0


def test_errors_found():
    bad = '''/ip adress add address=10.0.0.1/24
/ip address add adress=10.0.0.1/24
/ip/route/add dst-address=10.1.0.0/16 gatway=10.0.0.2
/ip route flush
/ip firewall filter
/system script add name=x source="/ip adress add foo=1"
'''
    r = cmdcheck.check_script(bad, _kids, "změna")
    errs = [e["error"] for e in r["errors"]]
    assert errs == ["/ip: neznámá položka „adress“", "/ip/address/add: neznámý parametr „adress“",
                    "/ip/route/add: neznámý parametr „gatway“", "/ip/route: neznámá položka „flush“"], errs
    assert r["errors"][1]["kind"] == "arg" and r["errors"][1]["path"] == "/ip/address/add" and r["errors"][1]["name"] == "adress"
    # string contents (script source) are not checked; a context switch without a command neither
    assert r["ok"] == 1
    # a path the dictionary does not know (the device did not answer) is "unchecked", not an error
    r = cmdcheck.check_script("/interface wireguard add name=x", lambda p: None if p else TREE[()], "x")
    assert r["errors"] == [] and r["unknown"] == 1


def test_s2s_and_gateway_scripts_parse():
    """Real controller scripts are split without tokenizer errors (every command starts with a path or `:`)."""
    from mtcontroller import s2s
    from test_s2s import _end

    inv = {"fw_filter": [], "fw_nat": [], "fw_mangle": [], "wg": [], "wg_peers": [], "routes_static": []}
    pairs, _ch = s2s.reconcile(inv, [_end()], set())
    src = "{\n" + "\n".join(a for a, _r in pairs if a) + "\n}"
    for st in cmdcheck.statements(src):
        assert st[0][:1] in "/:" or "=" in st[0], st


def test_api_check_and_gate():
    from helpers import drop_db
    from test_flow import _login
    from test_vpn import _setup

    from mtcontroller import plans
    from mtcontroller.db import operator_scope
    from mtcontroller.services import ServiceError

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        with operator_scope(db) as tx:
            tx.execute("UPDATE device SET ros_version = '7.20.1' WHERE id = %(d)s", {"d": gw})
            pid = tx.fetchone("""INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, revert_script,
                                                          basis_sha)
                                 VALUES (%(t)s, %(d)s, 'hardening', 'x', '[]', '/ip adress add address=10.9.9.1/24',
                                         '/ip address remove [find address="10.9.9.1/24"]', repeat('0', 64)) RETURNING id""",
                                 {"t": tid, "d": gw})["id"]
        cmdcheck.FETCH = _kids
        try:
            c = _login(app)
            r = c.post(f"/api/admin/tenants/{tid}/plans/{pid}/check")
            assert r.status_code == 200, r.text
            j = r.json()
            assert j["errors"][0]["where"] == "change" and "adress" in j["errors"][0]["error"] and j["checked"] == 2
            lst = c.get(f"/api/admin/tenants/{tid}/plans?status=draft").json()
            assert next(x for x in lst if x["id"] == pid)["cmd_check"]["errors"]
            # the dictionary was stored per device and version
            with operator_scope(db) as tx:
                n = tx.fetchone("SELECT count(*) AS n FROM console_dict WHERE device_id = %(d)s AND version = '7.20.1'",
                                {"d": gw})["n"]
            assert n >= 3
            # block mode: approval fails, the audit stays
            try:
                plans.approve_plan(db, settings, tid, pid, None)
                raise AssertionError("schválení mělo selhat")
            except ServiceError as e:
                assert "kontrola příkazů" in str(e)
            with operator_scope(db) as tx:
                assert tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action = 'plan.check_failed'")["n"] == 1
                assert tx.fetchone("SELECT status::text AS s FROM config_plan WHERE id = %(i)s", {"i": pid})["s"] == "draft"
            # settings: operator only; warn lets it pass
            assert c.put("/api/admin/system/cmdcheck", json_body={"mode": "nesmysl"}).status_code == 400
            assert c.put("/api/admin/system/cmdcheck", json_body={"mode": "warn"}).json()["mode"] == "warn"
            assert c.get("/api/admin/system/cmdcheck").json()["mode"] == "warn"
            assert cmdcheck.gate(db, tid, pid)["errors"]
        finally:
            cmdcheck.FETCH = None
        # without a dictionary (device unreachable) the plan passes as unchecked
        with operator_scope(db) as tx:
            tx.execute("DELETE FROM console_dict")
        res = cmdcheck.check_plan(db, tid, pid)
        assert res["errors"] == [] and res["unchecked"] == 2
    finally:
        drop_db(name)
