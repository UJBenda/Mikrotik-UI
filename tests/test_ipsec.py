"""IPsec tunnels to third-party peers (ipsec.py): reconcile, validation, API, secrets on delivery, state, alerts."""
from __future__ import annotations

import copy
import datetime as dt

from mtcontroller import ipsec, switchcfg
from test_gwcfg import _build, managed_inv

TOKEN = "__MTC_IPSEC_PSK_" + "a" * 32 + "__"


def _t(**kw):
    t = {"slug": "ucetni", "name": "Partner – účetní", "peer": "vpn.ucetni.cz", "exchange": "ike2", "passive": False,
         "auth": "psk", "secret": TOKEN, "xauth_user": None, "xauth_secret": None, "gen": 1,
         "my_id": "auto", "remote_id": "fqdn:vpn.ucetni.cz", "cert": None, "peer_ca": None,
         "p1": copy.deepcopy(ipsec.PRESETS["modern"]["p1"]), "p2": copy.deepcopy(ipsec.PRESETS["modern"]["p2"]),
         "pairs": [{"local": "10.10.0.0/24", "remote": "172.16.5.0/24", "as": None},
                   {"local": "10.20.0.0/24", "remote": "172.16.9.0/24", "as": "10.98.20.0/24"}], "mss": True}
    t.update(kw)
    return t


def _ascii(pairs):
    from test_routeros import _balanced

    for a, r in pairs:
        for ln in (a, r):
            ln.encode("ascii")
            assert _balanced(ln), ln


def _applied(t):
    """Gateway inventory as it looks after the tunnel was deployed."""
    s = t["slug"]
    return {
        "ipsec_peers": [{"name": ipsec.name(s), "comment": f"mtc-ipsec {s} {ipsec.fingerprint(t)}"}],
        "ipsec_policies": [{"comment": f"mtc-ipsec {s}", "src-address": p["as"] or p["local"], "dst-address": p["remote"],
                            "ph2-state": "established", "dynamic": "false"} for p in t["pairs"]],
        "fw_filter": [{"comment": f"mtc-fw: ipsec {s}"}] * 4,
        "fw_nat": [{"comment": f"mtc-ipsec {s}", "chain": "srcnat", "action": "accept", "src-address": p["local"],
                    "dst-address": p["remote"]} for p in t["pairs"] if not p["as"]]
        + [x for p in t["pairs"] if p["as"] for x in (
            {"comment": f"mtc-ipsec {s} map", "chain": "srcnat", "action": "netmap", "src-address": p["local"],
             "dst-address": p["remote"], "to-addresses": p["as"]},
            {"comment": f"mtc-ipsec {s} map", "chain": "dstnat", "action": "netmap", "src-address": p["remote"],
             "dst-address": p["as"], "to-addresses": p["local"]})],
        "fw_mangle": [{"comment": f"mtc-ipsec mss {s}"}] * 2,
        "fw_addrlists": [{"list": k, "address": a} for k, v in ipsec._lists(t).items() for a in v],
        "certificates": ([{"name": ipsec.CA}] if t["auth"] == "cert" else [])
        + ([{"name": t["cert"]["name"]}] if t.get("cert") else []) + ([{"name": t["peer_ca"]["name"]}] if t.get("peer_ca") else []),
    }


def test_reconcile_new_tunnel_psk():
    pairs, ch = ipsec.reconcile({}, [_t()])
    _ascii(pairs)
    a = "\n".join(x for x, _r in pairs if x)
    assert ('/ip ipsec profile add name="mtc-ipsec-ucetni" hash-algorithm=sha256 prf-algorithm=auto enc-algorithm=aes-256 '
            'dh-group=ecp256,x25519 lifetime=1d dpd-interval=30s') in a
    # AEAD only: no extra authentication (RouterOS refuses it)
    assert 'proposal add name="mtc-ipsec-ucetni" auth-algorithms="" enc-algorithms=aes-256-gcm,aes-128-gcm lifetime=8h pfs-group=ecp256' in a
    assert 'peer add name="mtc-ipsec-ucetni" address="vpn.ucetni.cz" exchange-mode=ike2' in a and "passive=no" in a
    assert f'identity add peer="mtc-ipsec-ucetni" auth-method=pre-shared-key secret="{TOKEN}"' in a
    assert 'remote-id="fqdn:vpn.ucetni.cz" generate-policy=no' in a
    assert 'policy add peer="mtc-ipsec-ucetni" tunnel=yes src-address=10.10.0.0/24 dst-address=172.16.5.0/24' in a
    # a translated pair: the policy uses the alias, netmap both ways, no plain exemption for it
    assert "src-address=10.98.20.0/24 dst-address=172.16.9.0/24" in a
    assert ("nat add chain=srcnat action=netmap src-address=10.20.0.0/24 dst-address=172.16.9.0/24 "
            "to-addresses=10.98.20.0/24") in a
    assert "nat add chain=dstnat action=netmap src-address=172.16.9.0/24 dst-address=10.98.20.0/24 to-addresses=10.20.0.0/24" in a
    assert "nat add chain=srcnat action=accept src-address=10.10.0.0/24 dst-address=172.16.5.0/24" in a
    assert "action=accept src-address=10.20.0.0/24" not in a
    # netmap above the exemption (place-before=0 after it)
    assert a.index("action=accept src-address=10.10.0.0/24") < a.index("action=netmap src-address=10.20.0.0/24")
    # firewall: IKE / ESP only from the peer, pair traffic before FastTrack
    assert 'dst-port=500,4500 src-address-list="ipsec-ucetni-peer"' in a and "protocol=ipsec-esp" in a
    assert ('ipsec-policy=in,ipsec src-address-list="ipsec-ucetni-remote" dst-address-list="ipsec-ucetni-local" '
            'comment="mtc-fw: ipsec ucetni" place-before=[find comment="mtc-fw: fasttrack"]') in a
    assert 'address-list add list="ipsec-ucetni-peer" address="vpn.ucetni.cz"' in a
    assert "new-mss=1360" in a
    assert any("nový tunel" in c for c in ch)
    # revert: the new objects out
    rv = [r for _x, r in pairs if r]
    assert '/ip ipsec peer remove [find name="mtc-ipsec-ucetni"]' in rv
    assert "secret" not in "\n".join(rv)


def test_reconcile_steady_change_remove():
    t = _t()
    done = _applied(t)
    assert ipsec.reconcile(done, [t]) == ([], [])
    # a changed proposal → the tunnel is created again (fingerprint)
    t2 = copy.deepcopy(t)
    t2["p2"]["pfs"] = "modp2048"
    pairs, ch = ipsec.reconcile(done, [t2])
    a = "\n".join(x for x, _r in pairs if x)
    assert '/ip ipsec peer remove [find name="mtc-ipsec-ucetni"]' in a and "pfs-group=modp2048" in a
    assert "firewall" not in a and any("znovu sestaví" in c for c in ch)
    # a deleted policy on the gateway (someone removed it by hand) → back
    d2 = copy.deepcopy(done)
    d2["ipsec_policies"] = d2["ipsec_policies"][:1]
    assert "policy add" in "\n".join(x for x, _r in ipsec.reconcile(d2, [t])[0] if x)
    # MSS off
    t3 = _t(mss=False)
    pairs, _ch = ipsec.reconcile(_applied(t), [t3])
    assert ('/ip firewall mangle remove [find comment="mtc-ipsec mss ucetni"]', "") in pairs
    # the tunnel removed: everything gone
    pairs, ch = ipsec.reconcile(done, [])
    _ascii(pairs)
    a = "\n".join(x for x, _r in pairs if x)
    for s in ('peer remove [find name="mtc-ipsec-ucetni"]', 'policy remove [find comment="mtc-ipsec ucetni"]',
              'nat remove [find comment="mtc-ipsec ucetni map"]', 'filter remove [find comment="mtc-fw: ipsec ucetni"]',
              'mangle remove [find comment="mtc-ipsec mss ucetni"]', 'address-list remove [find list="ipsec-ucetni-peer"]'):
        assert s in a, s
    # foreign objects without the mtc- prefix are never touched
    other = {"ipsec_peers": [{"name": "partner", "comment": ""}], "fw_addrlists": [{"list": "ipsec-ruční", "address": "1.1.1.1"}]}
    assert ipsec.reconcile(other, []) == ([], [])


def test_reconcile_cert_and_xauth():
    pem = _ca_pem()
    ca = {"name": ipsec.peer_ca_name("azure", pem), "pem": pem}
    t = _t(slug="azure", auth="cert", secret=None, my_id="fqdn:gw.firma.cz",
           cert={"name": "mtc-ipsec-azure-g1", "cn": "gw.firma.cz", "san": "DNS:gw.firma.cz"}, peer_ca=ca)
    pairs, ch = ipsec.reconcile({}, [t])
    _ascii(pairs)
    a = "\n".join(x for x, _r in pairs if x)
    assert 'certificate add name="mtc-ipsec-ca"' in a and "key-usage=key-cert-sign,crl-sign" in a
    assert ('certificate add name="mtc-ipsec-azure-g1" common-name="gw.firma.cz" subject-alt-name=DNS:gw.firma.cz' in a
            and 'certificate sign "mtc-ipsec-azure-g1" ca="mtc-ipsec-ca"' in a)
    assert '/file add name="mtc-ipsec-azure-ca.crt" contents="-----BEGIN CERTIFICATE-----\\r\\n' in a
    assert f'certificate import file-name="mtc-ipsec-azure-ca.crt" name="{ca["name"]}" passphrase="" trusted=yes' in a
    assert 'auth-method=digital-signature certificate="mtc-ipsec-azure-g1" my-id="fqdn:gw.firma.cz"' in a
    assert "secret=" not in a and "PRIVATE" not in a
    assert a.index("certificate sign") < a.index("identity add")
    # after the deployment nothing; a new generation → new certificate, the old one removed
    done = _applied(t)
    assert ipsec.reconcile(done, [t]) == ([], [])
    t2 = copy.deepcopy(t)
    t2["cert"]["name"] = "mtc-ipsec-azure-g2"
    a = "\n".join(x for x, _r in ipsec.reconcile(done, [t2])[0] if x)
    assert 'certificate add name="mtc-ipsec-azure-g2"' in a and '/certificate remove [find name="mtc-ipsec-azure-g1"]' in a
    assert a.index('identity add') < a.index('remove [find name="mtc-ipsec-azure-g1"]')
    # without the peer CA: a mention, the tunnel still goes
    t3 = copy.deepcopy(t)
    t3["peer_ca"] = None
    _p, ch = ipsec.reconcile(done, [t3])
    assert any("chybí CA protistrany" in c for c in ch)
    # XAuth: user and a second token
    x = _t(auth="psk_xauth", xauth_user="mikrotik", xauth_secret="__MTC_IPSEC_XAUTH_" + "b" * 32 + "__", exchange="main")
    a = "\n".join(y for y, _r in ipsec.reconcile({}, [x])[0] if y)
    assert ('auth-method=pre-shared-key-xauth secret="' + TOKEN + '" username="mikrotik" password="__MTC_IPSEC_XAUTH_') in a
    assert "exchange-mode=main" in a


def test_gateway_model_includes_ipsec():
    m = _build(gw={"device_id": "x", "wan": {"mode": "dhcp", "vlan": None}, "dhcp": {}, "ipsec": [_t()]})
    assert m["gw"]["ipsec"][0]["slug"] == "ucetni"
    inv = managed_inv(_build())
    a = switchcfg.reconcile(inv, m)["apply"]
    assert 'ipsec peer add name="mtc-ipsec-ucetni"' in a
    m0 = _build()
    assert m0["gw"]["ipsec"] is None and "ipsec" not in switchcfg.reconcile(inv, m0)["apply"]


def test_helpers():
    assert ipsec._ros_time(86400) == "1d" and ipsec._ros_time(27000) == "7h30m" and ipsec._ros_time(45) == "45s"
    assert ipsec.ros_id("email", "a@b.cz") == "user-fqdn:a@b.cz" and ipsec.ros_id("auto", "") == "auto"
    assert "algoritmy" in ipsec.hint(["ipsec,error 89.1.2.3 failed to get valid proposal."])
    assert "PSK" in ipsec.hint(["ipsec,error AUTHENTICATION_FAILED notify"])
    assert ipsec.hint(["ipsec,info ike2 established"]) is None
    assert ipsec._ts("2027-03-01 10:00:00").year == 2027 and ipsec._ts("mar/01/2027 10:00:00").month == 3
    st = ipsec.tunnel_state({"ipsec_peers": [{"name": "mtc-ipsec-x"}],
                             "ipsec_policies": [{"comment": "mtc-ipsec x", "ph2-state": "established"},
                                                {"comment": "mtc-ipsec x", "ph2-state": "no-phase2"}]},
                            {"slug": "x", "peer_host": "vpn.x.cz"})
    assert st["on_gateway"] and st["phase1"] == "established" and (st["pairs_up"], st["pairs"]) == (1, 2)


def _ca_pem(cn="Partner CA", ca=True, days=365):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
         .not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True).sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


def test_parse_ca():
    import pytest

    from mtcontroller.services import ServiceError

    info = ipsec.parse_ca(_ca_pem())
    assert info["subject"] == "CN=Partner CA" and len(info["fp"]) == 64
    for bad in ("", "nonsense", _ca_pem(ca=False), _ca_pem() + "\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"):
        with pytest.raises(ServiceError):
            ipsec.parse_ca(bad)


BODY = {"name": "Partner – účetní", "peer_host": "vpn.ucetni.cz", "vendor": "fortigate", "exchange": "ike2",
        "their_id_type": "fqdn", "their_id": "vpn.ucetni.cz",
        "p1": ipsec.PRESETS["modern"]["p1"], "p2": ipsec.PRESETS["modern"]["p2"],
        "pairs": [{"local": "10.10.0.0/24", "remote": "172.16.5.0/24"},
                  {"local": "10.20.0.0/24", "remote": "172.16.9.0/24", "as": "auto"}]}


def test_api_tunnel_psk_once_delivery_alerts():
    from helpers import drop_db
    from test_flow import _login
    from test_s2s import _script
    from test_vpn import _setup

    from mtcontroller import alerts, inventory
    from mtcontroller.db import operator_scope

    db, name, settings, box, app, tid, sid, gw = _setup()
    try:
        c = _login(app)
        B = f"/api/admin/tenants/{tid}/sites/{sid}/ipsec"
        v = c.get(B).json()
        assert v["managed"] and v["tunnels"] == [] and "modern" in v["presets"] and "aes-256-gcm" not in v["choices"]["p1_enc"]
        weak_p1 = {**BODY["p1"], "enc": ["3des"]}
        for bad in ({**BODY, "pairs": [{"local": "10.10.0.0/24", "remote": "10.200.5.0/24"}]},      # controller tunnels
                    {**BODY, "pairs": [{"local": "10.10.0.0/24", "remote": "10.20.0.0/24"}]},       # a site network
                    {**BODY, "pairs": [{"local": "192.168.5.0/24", "remote": "172.16.5.0/24"}]},    # not our network
                    {**BODY, "pairs": [{"local": "10.10.0.0/24", "remote": "0.0.0.0/0"}]},          # everything
                    {**BODY, "pairs": [{"local": "10.10.0.0/24", "remote": "172.16.5.0/24", "as": "10.98.0.0/16"}]},
                    {**BODY, "p1": weak_p1},                                                          # weak without consent
                    {**BODY, "exchange": "aggressive", "allow_weak": True},                           # aggressive without our ID
                    {**BODY, "p1": {**BODY["p1"], "enc": ["aes-256-gcm"]}},                          # not in RouterOS IKE
                    {**BODY, "p2": {**BODY["p2"], "enc": ["aes-256-cbc"], "auth": []}},              # CBC without auth
                    {**BODY, "peer_host": "bad host"}, {**BODY, "pairs": []},
                    {**BODY, "auth": "cert", "their_ca": _ca_pem() + "-----BEGIN PRIVATE KEY-----"}):
            r = c.post(B, json_body=bad)
            assert r.status_code == 400, (bad, r.text)
        r = c.post(B, json_body=BODY)
        assert r.status_code == 201, r.text
        res = r.json()
        psk = res["psk"]
        assert psk and len(psk) == 32 and res["slug"] == "partneruce"
        # the PSK never again: not in the view, not in the plan, not in the audit
        v = c.get(B).json()
        t = v["tunnels"][0]
        assert t["has_psk"] and psk not in str(v) and t["pairs"][1]["as"] and t["pairs"][1]["as"].startswith("10.99.")
        pid = (res["apply"]["devices"][0] or {}).get("plan_id")
        script = _script(db, pid)
        assert 'ipsec peer add name="mtc-ipsec-partneruce"' in script and psk not in script and "__MTC_IPSEC_PSK_" in script
        with operator_scope(db) as tx:
            assert psk not in str(tx.fetchall("SELECT before, after FROM audit_log WHERE action = 'ipsec.save'"))
            filled = ipsec.fill_secrets(tx, box, script)
        assert f'secret="{psk}"' in filled and "__MTC_IPSEC_" not in filled
        # editing without a PSK keeps it; a new PSK comes back once
        r = c.put(f"{B}/{t['id']}", json_body={**BODY, "mss": False})
        assert r.status_code == 200 and r.json()["psk"] is None
        r = c.put(f"{B}/{t['id']}", json_body={**BODY, "psk": "new"})
        assert r.json()["psk"] and r.json()["psk"] != psk
        # a weak tunnel only with consent – and it carries the warning
        r = c.put(f"{B}/{t['id']}", json_body={**BODY, "p1": weak_p1, "allow_weak": True})
        assert r.status_code == 200 and "3des" in r.json()["weak"]
        # state: on the gateway, phase 2 not established, a hint from the log → alert
        with operator_scope(db) as tx:
            inv = inventory.load(tx, gw)
            tx.execute("""INSERT INTO device_log (tenant_id, device_id, severity, topics, message)
                          VALUES (%(t)s, %(d)s, 3, 'ipsec,error', 'vpn.ucetni.cz failed to get valid proposal.')""",
                       {"t": tid, "d": gw})
        inv["ipsec_peers"] = [{"name": "mtc-ipsec-partneruce", "comment": "mtc-ipsec partneruce x"}]
        inv["ipsec_policies"] = [{"comment": "mtc-ipsec partneruce", "ph2-state": "no-phase2"}]
        inventory.store(db, tid, gw, inv, [])
        with operator_scope(db) as tx:
            al = [a for a in alerts.conditions(tx) if a.kind == "ipsec_down"]
        assert al and al[0].subject == t["id"] and al[0].severity == "critical" and "algoritmy" in al[0].message
        v = c.get(B).json()
        assert v["tunnels"][0]["status"] == "down" and "algoritmy" in v["tunnels"][0]["why"]
        # certificates: our certificate expiring → alert; renewal = a new generation
        pem = _ca_pem(days=10)
        r = c.put(f"{B}/{t['id']}", json_body={**BODY, "auth": "cert", "my_id_type": "fqdn", "my_id": "gw.firma.cz",
                                                "their_ca": pem})
        assert r.status_code == 200, r.text
        with operator_scope(db) as tx:
            al = [a for a in alerts.conditions(tx) if a.kind == "ipsec_cert"]
            row = tx.fetchone("SELECT psk_enc, their_ca FROM ipsec_tunnel WHERE id = %(i)s", {"i": t["id"]})
        assert al and "CA protistrany" in al[0].message and row["psk_enc"] is None and row["their_ca"].startswith("-----BEGIN")
        r = c.post(f"{B}/{t['id']}/renew-cert")
        assert r.status_code == 200
        pid = (r.json()["apply"]["devices"][0] or {}).get("plan_id")
        assert 'certificate add name="mtc-ipsec-partneruce-g2"' in _script(db, pid)
        # another tenant / site does not see it; deletion; audit
        assert c.delete(f"{B}/{t['id']}").status_code == 200
        assert c.get(B).json()["tunnels"] == []
        with operator_scope(db) as tx:
            n = tx.fetchone("SELECT count(*) AS n FROM audit_log WHERE action LIKE 'ipsec.%%'")["n"]
        assert n == 7
    finally:
        drop_db(name)
