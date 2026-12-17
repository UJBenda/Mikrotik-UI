"""Restore from a device backup: a script that survives errors (backup.restore_script) and re-establishing
management after the restore (services.reprovision_device)."""

from helpers import drop_db
from test_flow import _device_post, _login
from test_modules import _adopted, _env

from mtcontroller import backup, services
from mtcontroller.db import operator_scope, tenant_scope

# a shortened real export of a CRS328 (2026-12): continuation lines, certificate of the controller, safeguard leftovers
EXPORT = """# 2026-12-16 23:57:25 by RouterOS 7.25.2
# software id = TEST-0000
#
# model = CRS328-24P-4S+
/interface list
add name=MNG
/ip service
set ftp disabled=yes
set www-ssl available-from=192.168.93.110/32 certificate=mtc-rest disabled=no
/interface bridge
add comment=mtc-default:switch name=bridge protocol-mode=mstp region-name=\\
    micharna vlan-filtering=yes
/interface bonding
add mode=802.3ad name=bond2 slaves=ether21,ether22 transmit-hash-policy=\\
    layer-2-and-3
/system scheduler
add comment=mtc interval=1m name=mtc-checkin on-event="/system script run mtc-checkin"
add comment=mtc interval=1m name=mtc-confirm on-event="/system script run mtc-confirm-tick"
/system script
add dont-require-permissions=no name=mtc-revert owner=mtc-ctl source=""
add comment=mtc name=mtc-checkin source=":local url \\"https://x/api/checkin\\"\\r\\
    \\n:log info \\"a\\\\\\\\b\\""
/interface bridge port
add bridge=bridge comment=Hyper-V frame-types=admit-only-vlan-tagged \\
    interface=ether16
# port is already slave
add bridge=bridge interface=bond2
/interface bridge vlan
add bridge=bridge comment=mtc:v93 tagged=\\
    bridge,ether16,bond2 vlan-ids=93
"""


def test_export_commands_joins_lines():
    cmds = backup.export_commands(EXPORT)
    assert ("/interface list", "add name=MNG") in cmds
    assert ("/interface bridge", "add comment=mtc-default:switch name=bridge protocol-mode=mstp region-name=micharna "
            "vlan-filtering=yes") in cmds
    assert ("/interface bridge vlan", "add bridge=bridge comment=mtc:v93 tagged=bridge,ether16,bond2 vlan-ids=93") in cmds
    # a script source with escapes stays one command; comments are gone
    src = [c for m, c in cmds if m == "/system script" and "mtc-checkin" in c][0]
    assert src.endswith('\\\\b\\""') and "\\r\\n:log info" in src
    assert not any(c.startswith("#") for _m, c in cmds)


def test_restore_script():
    out = backup.restore_script(EXPORT, identity="CORE02", serial="HNB0", taken_at="2026-12-16 17:16 UTC",
                                admin_password="Obnova-123456")
    out.encode("ascii")
    lines = out.splitlines()
    assert lines[0].startswith("# Restore of CORE02 (HNB0)") and ":delay 15s" in lines
    # every command protected: an error is counted and logged, the import goes on
    cmds = [ln for ln in lines if ln.startswith(":do { /")]
    # 10 from the export + switching VLAN filtering on + the admin password
    assert len(cmds) == 12 and all("on-error={ :global mtcObnova; :set mtcObnova ($mtcObnova + 1); :log warning" in ln
                                   for ln in cmds)
    a = "\n".join(lines)
    # the controller certificate is never in an export: www-ssl without it and switched off (Re-establish management)
    assert ":do { /ip service set www-ssl available-from=192.168.93.110/32 } on-error" in a
    assert "certificate=mtc-rest" not in a
    # safeguard leftovers do not come back, the check-in stays (the device reports to the controller)
    assert "mtc-confirm" not in a and "mtc-revert" not in a and "name=mtc-checkin" in a
    # VLAN filtering only at the end
    assert "region-name=micharna }" in a
    assert a.index("/interface bridge vlan add") < a.index('/interface bridge set [find name="bridge"] vlan-filtering=yes')
    # admin password at the end, the counter in the log, the global removed
    assert ':do { /user set [find name="admin"] password="Obnova-123456" }' in a
    assert ':log info ("obnova: hotovo, chyb: " . $mtcObnova)' in a
    assert lines[-2] == '/system script environment remove [find name="mtcObnova"]'
    assert lines[-1] == "# 10 commands from the backup, 2 left out (controller safeguard leftovers)"
    from test_routeros import _balanced

    for ln in lines:
        if not ln.startswith("#"):
            assert _balanced(ln), ln


def test_restore_api_and_reprovision():
    db, name, settings, box, app, tid, sid = _env()
    try:
        sw = _adopted(db, box, tid, sid, "SW1", "10.200.1.2", "sw")
        backup.store(db, box, tid, sw, EXPORT, reason="manual")
        with operator_scope(db) as tx:
            bid = tx.fetchone("SELECT id FROM device_backup WHERE device_id = %(d)s", {"d": sw})["id"]
            old_pw = tx.fetchone("SELECT 1 AS x FROM device_secret WHERE device_id = %(d)s AND kind = 'api_password'", {"d": sw})
        assert old_pw
        c = _login(app)
        base = f"/api/admin/tenants/{tid}/devices/{sw}"
        assert c.post(f"{base}/backups/{bid}/restore-script", json_body={"admin_password": "short"}).status_code == 400
        r = c.post(f"{base}/backups/{bid}/restore-script", json_body={"admin_password": "Obnova-123456"})
        assert r.status_code == 200 and 'password="Obnova-123456"' in r.text and "certificate=mtc-rest" not in r.text
        assert 'filename="obnova-SW1-' in r.headers["content-disposition"]
        with operator_scope(db) as tx:
            au = tx.fetchone("SELECT after FROM audit_log WHERE action = 'device.backup_restore_script'")
        assert au and "Obnova" not in str(au["after"])
        # after the restore: Re-establish management – new password, provisioning, queue and plans cancelled
        with tenant_scope(db, tid) as tx:
            services.enqueue(tx, tid, sw, "reboot", {})
            tx.execute("""INSERT INTO config_plan (tenant_id, device_id, module, summary, changes, script, basis_sha, status)
                          VALUES (%(t)s, %(d)s, 'switch', 'x', '{}', '/x', repeat('a', 64), 'draft')""", {"t": tid, "d": sw})
            before = services.get_secret(tx, box, sw, "api_password")
        r = c.post(f"{base}/reprovision", json_body={})
        assert r.status_code == 200, r.text
        with operator_scope(db) as tx:
            d = tx.fetchone("SELECT state::text AS s, api_cert_fingerprint, managed_at, site_id FROM device WHERE id = %(d)s", {"d": sw})
            cmds = tx.fetchall("SELECT kind, status::text AS s FROM device_command WHERE device_id = %(d)s ORDER BY id", {"d": sw})
            plan = tx.fetchone("SELECT status::text AS s FROM config_plan WHERE device_id = %(d)s", {"d": sw})["s"]
            after = services.get_secret(tx, box, sw, "api_password")
        assert d["s"] == "provisioning" and d["api_cert_fingerprint"] is None and str(d["site_id"]) == sid
        assert [(x["kind"], x["s"]) for x in cmds] == [("reboot", "cancelled"), ("provision", "queued")]
        assert plan == "discarded" and after != before
        # the device checks in with its key and reports the new certificate – accepted in provisioning
        fp = "ab" * 32
        assert _device_post(app, "/api/checkin", "key-SW1", {"sstp": "up", "fp": fp}).status_code == 200
        with operator_scope(db) as tx:
            assert tx.fetchone("SELECT api_cert_fingerprint FROM device WHERE id = %(d)s", {"d": sw})["api_cert_fingerprint"] == fp
            assert tx.fetchone("SELECT 1 FROM audit_log WHERE action = 'device.reprovision'")
    finally:
        drop_db(name)
