import re

import pytest

from mtcontroller import routeros
from mtcontroller.routeros import FetchOpts, ProvisionParams, q, q_source


def test_quote_escapes_specials():
    assert q('a"b') == r'"a\"b"'
    assert q("a$b") == r'"a\$b"'
    assert q("a\\b") == r'"a\\b"'
    assert q("x?y") == r'"x\?y"'


def test_quote_rejects_non_ascii_and_newlines():
    for bad in ("ř", "a\nb", "a\rb", "\x00"):
        with pytest.raises(ValueError):
            q(bad)


def test_injection_attempt_stays_inside_string():
    evil = '"; /system reset-configuration; :put "'
    lit = q(evil)
    # no unescaped quote may be inside a literal
    inner = lit[1:-1]
    assert re.search(r'(?<!\\)"', inner) is None


def _balanced(script: str) -> bool:
    depth = 0
    in_str = False
    esc = False
    for ch in script:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_str


OPTS = FetchOpts("yes-without-crl")
OPTS_CA = FetchOpts("yes-without-crl", "http://c.example/mtc-ca.crt", "ab" * 32)
P = ProvisionParams("10.200.0.1", "vpn1.example.cz", "mtc-HG409", "pw-sstp_123", "pw-api-456")
PL = ProvisionParams("192.168.88.10", "", "mtc-HG409", "", "pw-api-456", local=True)


def test_all_scripts_are_balanced():
    scripts = [
        routeros.adopt_stage1("https://c.example/adopt/T/register", OPTS),
        routeros.adopt_stage2("https://c.example/api/checkin", "KEY_abc-123", OPTS),
        routeros.wrap_command("https://c.example/api/checkin/ack?id=5", "KEY", routeros.provision_body(P, OPTS), OPTS),
        routeros.wrap_command("https://c.example/api/checkin/ack?id=8", "KEY", routeros.provision_body(PL, OPTS), OPTS),
        routeros.wrap_command("https://c.example/api/checkin/ack?id=6", "KEY", "", OPTS, tail=routeros.REBOOT_TAIL),
        routeros.wrap_command("https://c.example/api/checkin/ack?id=7", "KEY", "", OPTS, tail=routeros.DEPROVISION_TAIL),
        routeros.error_script("token neplatny"),
        routeros.checkin_source("https://c.example/api/checkin", "KEY", OPTS),
        "{\n" + routeros.trust_ca_body(OPTS_CA) + "}\n",
        routeros.adopt_one_liner("https://c.example", "T", OPTS_CA),
        "{\n" + routeros.net_bootstrap_body(["tik.cesnet.cz"]) + "}\n",
        routeros.winbox_cleanup("mtc-wbx-martin-7f3a"),
    ]
    for s in scripts:
        assert _balanced(s), s
        s.encode("ascii")  # RouterOS scripts must be pure ASCII


def test_stage2_embeds_checkin_source_escaped():
    s = routeros.adopt_stage2("https://c.example/api/checkin", "KEY_abc", OPTS)
    m = re.search(r'source=(".*")\n', s)
    assert m, s
    lit = m.group(1)
    # the source is one line with \r\n instead of real line ends
    assert "\n" not in lit and "\\r\\n" in lit
    assert "Bearer KEY_abc" in lit
    assert _balanced(lit)


def test_provision_restricts_to_controller():
    body = routeros.provision_body(P, OPTS)
    assert 'verify-server-certificate=yes' in body
    assert 'address="10.200.0.1/32"' in body  # the service account only from management via the concentrator
    assert "/ip route add" not in body  # no route – check-in must not end up in the tunnel
    assert 'in-interface="mtc-sstp" action=drop' in body  # drop the rest from the tunnel
    assert 'chain=forward in-interface="mtc-sstp" action=drop' in body  # from the tunnel nowhere further
    assert "add-default-route=no" in body
    # www-ssl that was off so far is opened only for management, not for the whole world
    assert ':if ($wasOff) do={ /ip service set www-ssl address="10.200.0.1/32" }' in body
    assert body.index("wasOff [/ip service get www-ssl disabled]") < body.index("www-ssl certificate=")
    # no interactive access for the service account
    assert "ssh" not in routeros.MTC_GROUP_POLICY and "winbox" not in routeros.MTC_GROUP_POLICY


def test_local_provision_without_tunnel():
    """Local mode: no SSTP, management only from the controller address, nothing is dropped."""
    body = routeros.provision_body(PL, OPTS)
    assert "sstp-client add" not in body and 'sstp-client remove [find name="mtc-sstp"]' in body
    assert "in-interface" not in body and "action=drop" not in body
    assert 'chain=input src-address="192.168.88.10" protocol=tcp dst-port=$port action=accept comment="mtc: sprava REST"' in body
    assert 'address="192.168.88.10/32"' in body  # the service account and www-ssl only from the controller
    # a safe move to the top (no "move before itself")
    assert "($me->0) != ($all->0)" in body
    assert _balanced(body) and body.isascii()
    # the tunnel variant did not change
    assert 'in-interface="mtc-sstp" action=drop' in routeros.provision_body(P, OPTS)


def test_https_certs_signed_by_local_ca(tmp_path):
    """RouterOS v7: a tls-server certificate is not signed without a CA ("CA not found") – signed by a local CA."""
    from helpers import make_settings
    from mtcontroller.concentrator import concentrator_script

    st = make_settings(tmp_path)
    for s in (routeros.provision_body(P, OPTS), concentrator_script(st, st.tunnel.concentrators[0], "pw")):
        assert 'key-usage=key-cert-sign,crl-sign' in s and 'ca="mtc-ca"' in s
        assert s.index('/certificate sign "mtc-ca"') < s.index('ca="mtc-ca"')
        assert "private-key=yes" in s  # an unfinished template after an error is replaced
        assert _balanced(s)
    one = routeros.signed_cert("x", "cn")
    assert one.count("/certificate sign") == 2 and one.isascii()


def test_lab_mode_disables_verification_everywhere():
    lab = FetchOpts("no")
    assert "verify-server-certificate=no" in routeros.provision_body(P, lab)
    assert "check-certificate=no" in routeros.adopt_stage1("https://x/adopt/T/register", lab)


def test_reboot_after_ack():
    s = routeros.wrap_command("https://c/api/checkin/ack?id=1", "K", "", OPTS, tail=routeros.REBOOT_TAIL)
    assert s.index("/tool fetch") < s.index("/system reboot")


def test_q_source_rejects_non_ascii():
    with pytest.raises(ValueError):
        q_source("ř")


def test_concentrator_script_is_ascii_and_balanced(tmp_path):
    from helpers import make_settings
    from mtcontroller.concentrator import concentrator_script

    st = make_settings(tmp_path)
    s = concentrator_script(st, st.tunnel.concentrators[0], "heslo_123")
    assert "/ip settings set rp-filter=strict" in s        # the source of logs and NetFlow cannot be spoofed as another device
    assert _balanced(s)
    s.encode("ascii")
    assert 'local-address="10.200.0.1"' in s and "port=8443" in s
    assert 'address=($ctrl . "/32")' in s
    assert 'key-type' in s and '[Rr][Ss][Aa]' in s  # SSTP only with an RSA certificate
    assert 'action=src-nat to-addresses="10.200.0.1"' in s
    # syslog from the device to the controller; move only a rule that is not first yet (RouterOS otherwise fails with an error)
    assert 'action=dst-nat to-addresses=$ctrl to-ports=5514' in s and 'dst-port=5514 action=accept comment="mtc: syslog' in s
    # flows from gateways (NetFlow) the same way as logs
    assert 'action=dst-nat to-addresses=$ctrl to-ports=2055' in s and 'dst-port=2055 action=accept comment="mtc: netflow' in s
    assert s.count("($me->0) != $first") == 2 and " move [find comment" not in s


def test_scheduler_has_explicit_start_and_quiet_fetch():
    # RouterOS 7.24–7.24.4 does not run a scheduler with the default start
    s = routeros.adopt_stage2("https://c.example/api/checkin", "K", OPTS)
    assert "start-date=[/system clock get date] start-time=00:00:00" in s
    src = routeros.checkin_source("https://c.example/api/checkin", "K", OPTS)
    assert "as-value]" in src  # fetch output does not accumulate in the script


def test_firewall_move_skips_dynamic_rules(tmp_path):
    # a default configuration with fasttrack has a dynamic rule at the top,
    # before which RouterOS refuses a move → provisioning would fail
    from helpers import make_settings
    from mtcontroller.concentrator import concentrator_script

    st = make_settings(tmp_path)
    for s in (routeros.provision_body(P, OPTS),
              concentrator_script(st, st.tunnel.concentrators[0], "heslo_123")):
        moves = [ln for ln in s.splitlines() if " move " in ln and not ln.lstrip().startswith("#")]
        assert moves
        for ln in moves:
            # move target = the first non-dynamic rule (directly, or via $first from find dynamic=no)
            assert "find dynamic=no]->0" in ln or ("destination=$first" in ln and "find dynamic=no]->0" in s), ln
        assert re.search(r"find\]\s*->", s) is None


def test_upgrade_scripts():
    for s in (routeros.wrap_command("https://c/api/checkin/ack?id=1", "K", routeros.upgrade_body("7.20.5"), OPTS,
                                    tail=routeros.upgrade_tail("7.20.5")),
              routeros.wrap_command("https://c/api/checkin/ack?id=2", "K", routeros.FIRMWARE_BODY, OPTS,
                                    tail=routeros.FIRMWARE_TAIL)):
        assert _balanced(s), s
        s.encode("ascii")
    # RouterBOOT failure (often device-mode routerboard=no): reason into /log and :error → the command ends "failed"
    assert "device-mode get routerboard" in routeros.FIRMWARE_BODY and ':error "mtc: RouterBOOT upgrade selhal"' in routeros.FIRMWARE_BODY
    for bad in ("7.20.5; /system reset-configuration", "latest", "", '7.1"'):
        with pytest.raises(ValueError):
            routeros.upgrade_body(bad)
        with pytest.raises(ValueError):
            routeros.upgrade_tail(bad)


def test_personal_account_script():
    """The `accounts` command: only users with the comment "mtc user", ASCII, balanced braces; a password with special
    characters is escaped."""
    from mtcontroller import rosaccounts

    class Tx:
        def fetchone(self, sql, params=None):
            return {"tenant_id": "t1"}

    orig = rosaccounts._password
    rosaccounts._password = lambda tx, box, tenant, user: 'Moje "tajne" $heslo?'
    try:
        body = rosaccounts.render(Tx(), None, {"params": {
            "want": {"kdvorak": {"u": "u1", "g": "write", "r": 1}, "Bad Name": {"u": "u2", "g": "full", "r": 1},
                     "novak": {"u": "u3", "g": "root", "r": 1}},
            "drop": ["stary", "x y"]}}, {"id": "d1"})
    finally:
        rosaccounts._password = orig
    assert body.startswith("{\n") and body.rstrip().endswith("}")
    assert '/user remove [find name="stary" comment="mtc user"]' in body and "x y" not in body
    assert ':if ([:len [/user find name="kdvorak"]] = 0) do={ /user add name="kdvorak" group=write' in body
    assert 'password="Moje \\"tajne\\" \\$heslo\\?" comment="mtc user"' in body
    assert '/user set [find name="kdvorak" comment="mtc user"] group=write' in body
    assert "Bad Name" not in body and "novak" not in body          # a malformed name / an unknown group is skipped
    body.encode("ascii")
    assert body.count("{") == body.count("}") and body.count("[") == body.count("]")
    assert '/user remove [find comment="mtc user"]' in routeros.DEPROVISION_TAIL


def test_takeover_scripts():
    """Takeover into management (switchcfg): command, bootstrap, confirmation, reconcile – ASCII and balanced."""
    import test_switchcfg as t

    from mtcontroller import switchcfg

    m = switchcfg.build(t.INV, t.INTENT, {"ports": {"sfp1": {"mode": "off"}}}, model_name="CRS326", identity="SW")
    boot = switchcfg.bootstrap(m, routeros.provision_body(P, OPTS),
                               routeros.checkin_install("https://c.example/api/checkin", "KEY", OPTS),
                               reverted_url="https://c.example/api/checkin/ack?id=9&status=reverted",
                               auth_header="Authorization: Bearer KEY", check_certificate="yes-without-crl",
                               backup_password="PW")
    cmd = routeros.wrap_command("https://c.example/api/checkin/ack?id=9", "KEY",
                                switchcfg.takeover_body("https://c.example/api/checkin/bootstrap?id=9",
                                                        "Authorization: Bearer KEY", "yes-without-crl", "PW"),
                                OPTS, tail=switchcfg.TAKEOVER_TAIL)
    conf = routeros.wrap_command("https://c.example/api/checkin/ack?id=10", "KEY", switchcfg.TAKEOVER_CONFIRM, OPTS)
    rec = switchcfg.reconcile(t._managed_inv(), switchcfg.build(t._managed_inv(), t.INTENT, {"ports": {"ether2": {"mode": "off"}}}))
    # LACP on a managed switch (non-adjacent ports too): reconcile and clean takeover
    bonded = {"bonds": [{"name": "bond-mtc1", "ports": ["ether2", "sfp1"], "mode": "trunk"}]}
    mb = switchcfg.build(t._managed_inv(), t.INTENT, bonded, model_name="CRS326")
    lacp = switchcfg.reconcile(t._managed_inv(), mb)
    undo = switchcfg.reconcile(t._bonded_inv(t._managed_inv(), mb), switchcfg.build(t._managed_inv(), t.INTENT, {}))
    assert 'comment="mtc"' in next(ln for ln in lacp["apply"].splitlines() if "bonding add" in ln)
    # emergency access: the MNG port and MAC WinBox only from the management network (clean takeover and reconcile)
    mng_m = switchcfg.build(t._managed_inv(), t.INTENT, {"mng_port": "ether4"}, model_name="CRS326")
    mng = switchcfg.reconcile(dict(t._managed_inv(), mac_winbox={"allowed-interface-list": "all"},
                                   mac_server={"allowed-interface-list": "all"}), mng_m)
    assert "mac-winbox set allowed-interface-list" in mng["apply"] and 'comment="mtc MNG"' in mng["apply"]
    assert 'list="mtc-mgmt"' in boot and "mac-winbox set" in boot
    for s in (boot, cmd, conf, rec["apply"], rec["revert"], lacp["apply"], lacp["revert"], undo["apply"], undo["revert"],
              switchcfg.config_body(mb), mng["apply"], mng["revert"], switchcfg.config_body(mng_m)):
        assert _balanced(s), s
        s.encode("ascii")
    # check-in reports a running takeover
    assert 'comment="mtc-takeover"' in routeros.checkin_source("https://c.example/api/checkin", "KEY", OPTS)


def test_gateway_scripts():
    """Managed gateway (gwcfg): bootstrap (DHCP, PPPoE in a VLAN, static WAN) and reconcile – ASCII and balanced."""
    import copy

    import test_gwcfg as t

    from mtcontroller import intent, switchcfg

    out = []
    for wan in ({"mode": "dhcp", "vlan": None}, {"mode": "pppoe", "vlan": 848, "user": "isp@isp"},
                {"mode": "static", "vlan": None, "address": "203.0.113.10/29", "gateway": "203.0.113.9", "dns": ["8.8.8.8"]}):
        m = t._build(gw={"device_id": "x", "wan": wan, "dhcp": {}})
        assert m["blockers"] == []
        out.append(switchcfg.bootstrap(m, routeros.provision_body(P, OPTS),
                                       routeros.checkin_install("https://c.example/api/checkin", "KEY", OPTS),
                                       reverted_url="https://c.example/api/checkin/ack?id=9&status=reverted",
                                       auth_header="Authorization: Bearer KEY", check_certificate="yes-without-crl",
                                       backup_password="PW", secrets={"wan_password": 'he"slo $x'}))
    raw = copy.deepcopy(t.INTENT_RAW)
    raw["networks"][3]["subnet"] = "10.30.0.0/24"
    raw["networks"].pop(2)
    inv = t.managed_inv()
    rec = switchcfg.reconcile(inv, t._build(inv, it=intent.validate(raw)))
    assert rec["changes"]
    for s in out + [rec["apply"], rec["revert"]]:
        assert _balanced(s), s
        s.encode("ascii")
    # everything the gateway creates carries the mtc mark (comment or name)
    body = switchcfg.config_body(t._build())
    for ln in body.splitlines():
        if " add " in ln and not ln.startswith("#"):
            assert "mtc" in ln, ln


def test_default_config_scripts():
    """Default configuration by role and the zone firewall (defaults, fwmatrix) – ASCII and balanced."""
    from mtcontroller import defaults

    for role in defaults.ROLES:
        s = defaults.script(role, "https://c.example/enroll/KEY?role=" + role, OPTS)
        assert _balanced(s), role
        s.encode("ascii")
    s = defaults.one_liner("https://c.example/enroll/KEY/default/switch", OPTS)
    assert _balanced(s)
    s.encode("ascii")


def test_wifi_vlan_scripts():
    """The mtc-wifi-vlan script on the AP (radio VLANs by MAC) – ASCII, balanced, with an empty table too."""
    from mtcontroller import wificfg

    for table in ([{"mac": "0A:55:31:53:B9:2E", "ssid": "Firma", "pvid": 10, "tagged": [30, 40]},
                   {"mac": "08:55:31:53:B9:2F", "ssid": "Hoste", "pvid": 20, "tagged": []}], []):
        s = routeros.wrap_command("https://c.example/api/checkin/ack?id=11", "KEY", wificfg.cap_vlan_body(table), OPTS)
        assert _balanced(s), s
        s.encode("ascii")
        assert _balanced(wificfg.cap_vlan_source(table))


def test_identity_scripts():
    """Renaming the device and the CAPsMAN name on the AP – ASCII, balanced, without command injection."""
    import pytest

    from mtcontroller import services

    for body in (services.identity_body("SW-sklad_1.patro"), services.cap_names_body(["SW-core", "SW-hlavni"])):
        s = routeros.wrap_command("https://c.example/api/checkin/ack?id=12", "KEY", body, OPTS)
        assert _balanced(s), s
        s.encode("ascii")
    for bad in ('x"; /system reset', "Sklad přízemí", "a b", "", "-x", "x" * 64):
        with pytest.raises(services.ServiceError):
            services.identity_body(bad)


def test_syslog_scripts():
    """Logs from the device: the mtc action script (all levels) – ASCII, balanced."""
    from mtcontroller import devlog

    for level in devlog.LEVELS:
        s = routeros.wrap_command("https://c.example/api/checkin/ack?id=13", "KEY",
                                  devlog.config_body(level, "10.200.0.1", 5514, "10.200.1.2"), OPTS)
        assert _balanced(s), s
        s.encode("ascii")


def _outside_strings(s: str) -> str:
    out, in_str, esc = [], False, False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            out.append("_")
            continue
        if ch == '"':
            in_str = True
        out.append(ch)
    return "".join(out)


def test_one_liners_separate_statements():
    """One-line commands for the terminal: after a `}` followed by another command there must be a `;`
    (otherwise RouterOS: bad parameter /tool). Verified on a device – a bug from practice."""
    from mtcontroller import defaults

    for line in (routeros.adopt_one_liner("https://c.example", "T", OPTS_CA),
                 routeros.adopt_one_liner("https://c.example", "T", OPTS),
                 defaults.one_liner("https://c.example/enroll/K/default/ap", OPTS_CA),
                 defaults.one_liner("https://c.example/enroll/K/default/ap", OPTS)):
        bare = _outside_strings(line)
        assert "\n" not in line and _balanced(line)
        assert not re.search(r"\}\s+[/:]", bare), line
        line.encode("ascii")


def test_net_bootstrap_only_for_blank_device():
    """An empty MikroTik (configuration wiped): bridge + all ethernets + DHCP client, waits for an address and NTP; a
    device with an IP / DHCP client does not change. Order: network → CA → adoption."""
    # device-mode: adoption first verifies that the device may use fetch and scheduler, and reports it understandably
    g = routeros.device_mode_guard()
    assert _balanced(g) and g.isascii() and "device-mode get fetch" in g and "on-error={}" in g
    # a setting the user did not change comes empty → the mode's default state (home = off)
    assert ':if ([:typeof $f] != "bool") do={ :set f ($m != "home") }' in g and '[:typeof $s] = "str"' in g
    # recommends allowing only what is needed, not switching the whole device to advanced
    assert "update fetch=yes scheduler=yes" in g and "mode=advanced" not in g
    line = routeros.adopt_one_liner("https://c.test", "tok", routeros.FetchOpts(check_certificate="yes"))
    assert line.startswith("{ :local mtcdm true;") and line.index(":error") < line.index("/tool fetch") and _balanced(line)
    b = routeros.net_bootstrap_body(["tik.cesnet.cz", "x; /system reset"])
    assert b.startswith(':if ([:len [/ip address find]] = 0 && [:len [/ip dhcp-client find]] = 0) do={')
    assert 'comment="mtc bootstrap"' in b and "/ip dhcp-client add interface=bridge" in b
    assert 'status="bound"' in b and ':error "mtc: DHCP' in b
    assert 'servers="tik.cesnet.cz"' in b and "reset" not in b  # an invalid NTP name is discarded
    line = routeros.adopt_one_liner("https://c.example", "T", OPTS_CA, ["pool.ntp.org"])
    assert line.index("dhcp-client add") < line.index("mtc-ca.crt") < line.index("/adopt/T")


def test_device_trust_line():
    """`mtc-admin device-trust`: the controller CA on one line for the device terminal."""
    opts = routeros.FetchOpts("yes-without-crl", "http://192.168.77.80/mtc-ca.crt", "ab" * 32)
    line = "{ " + routeros._one_line(routeros.trust_ca_body(opts)) + " }"
    assert "\n" not in line and line.isascii() and _balanced(line)
    assert f'fingerprint="{"ab" * 32}"' in line and "trusted=yes" in line


def test_q_rejects_trailing_newline():
    """`$` in re.match also matches before a trailing \\n – a value ending with a newline must not get into the script."""
    import pytest

    for bad in ("abc\n", "\n", "a\r", "a\tb", "é"):
        with pytest.raises(ValueError):
            routeros.q(bad)
    assert routeros.q("abc") == '"abc"' and routeros.q("") == '""'
    with pytest.raises(ValueError):
        routeros.q_source("ok\r")


def test_winbox_cleanup_script():
    s = routeros.winbox_cleanup("mtc-wbx-martin-7f3a")
    assert s.startswith("{") and s.endswith("}") and _balanced(s) and s.isascii()
    assert s.count('name="mtc-wbx-martin-7f3a"') == 3 and "/system scheduler remove" in s
    # a name outside the pattern (command injection) does not pass
    with pytest.raises(ValueError):
        routeros.winbox_cleanup('mtc-wbx-a-0000"]; /user remove [find')


def test_wan_scenario_scripts():
    """Multi-link scenarios (wanscen): ASCII, balanced, everything marked mtc-wan; revert cleans up the same."""
    from mtcontroller import wanscen
    from test_wanconf import two

    inv = two()
    inv["addresses"].append({"address": "192.168.20.1/24", "interface": "vlan20", "network": "192.168.20.0"})
    for cfg in ({"scenario": "A", "links": [{"iface": "ether1"}, {"iface": "ether2", "role": "backup"}]},
                {"scenario": "B", "links": [{"iface": "ether1", "role": "lb", "weight": 3}, {"iface": "ether2", "role": "lb"}],
                 "split": "conn", "servers": [{"ip": "192.168.88.10", "iface": "ether1", "out_ports": "25,587"}]},
                {"scenario": "C", "links": [{"iface": "ether1"}, {"iface": "ether2"}],
                 "nets": [{"net": "192.168.20.0/24", "iface": "ether2"}], "public_dns": True}):
        g = wanscen.generate(wanscen.normalize(cfg, wanscen.detect(inv)), inv)
        for s in (g["apply"], g["revert"]):
            s.encode("ascii")
            assert _balanced(s), s
        for line in g["apply"].splitlines():
            if re.match(r"/(ip|routing|tool|system) \S+.* add ", line) or re.match(r"/\S+( \S+)* add ", line):
                assert 'comment="mtc-wan' in line, line
        # the plan must be wrappable into a script with revert (lines for q_source)
        routeros.safe_apply_body(g["apply"], g["revert"], "https://c.example/r", "k", OPTS, 5)
        routeros.safe_apply_body(g["revert"], g["apply"], "https://c.example/r", "k", OPTS, 5)
        assert "/routing table remove" in g["revert"] and "/system script remove" in g["revert"]


def test_vpn_peer_scripts():
    """VPN client: add / remove – ASCII, balanced, everything with the comment mtc-vpn, PSK only as a token."""
    import datetime as dt

    from mtcontroller import vpn

    c = {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "slug": "petr-dvorak-nb", "address": "10.250.5.2",
         "public_key": "A" * 43 + "=", "expires_at": dt.datetime(2026, 12, 12, 23, 59, 59, tzinfo=dt.timezone.utc)}
    add = "\n".join(vpn._peer_lines({"slug": "tech"}, c))
    rm = "\n".join(vpn._remove_lines(c))
    for s in (add, rm):
        s.encode("ascii")
        assert _balanced(s), s
    for ln in add.splitlines():
        assert 'comment="mtc-vpn 1b4e28ba2fa111d2883f0016d3cca427"' in ln
    assert 'preshared-key="__MTC_WGPSK_1b4e28ba2fa111d2883f0016d3cca427__"' in add
    assert "start-date=2026-12-12 start-time=23:59:59" in add and "peers disable" in add


def test_vpn_watch_and_extras_scripts():
    """Monitoring VPN clients on the gateway and client extras (limit, duration): ASCII, balanced."""
    from mtcontroller import gwcfg, vpn

    for auto in ([], ["wg-tech", "wg-ext"]):
        s = gwcfg.vpn_watch_script(auto)
        s.encode("ascii")
        assert _balanced(s), s
        for ln, _r in gwcfg._vpn_watch_pairs({}, [{"iface": i, "on_misuse": "disable"} for i in auto] or [{"iface": "wg-a"}])[0]:
            ln.encode("ascii")
            assert _balanced(ln), ln
    c = {"id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "slug": "x", "address": "10.250.5.9", "limit_mbps": 5,
         "hours": {"days": ["mon"], "from": "07:00", "to": "18:00", "enforce": True}}
    for ln in vpn._extra_lines(c) + vpn._extra_remove(c):
        ln.encode("ascii")
        assert _balanced(ln), ln
        assert 'comment="mtc-vpn 1b4e28ba2fa111d2883f0016d3cca427"' in ln


def test_vpn_cloud_scripts():
    """IP Cloud (DDNS) for VPN: enabled in the gateway reconcile, revert to the original state; /ip cloud has no comment."""
    from mtcontroller import gwcfg

    for was in ("false", "auto"):
        inv = {"fw_filter": [], "cloud": {"ddns-enabled": was}}
        pairs, _ch = gwcfg._vpn_reconcile(inv, {"vpn": [{"iface": "wg-a", "name": "A", "port": 51820, "mtu": 1420,
                                                          "address": "10.250.5.1/26", "zone": "VPN-A", "ddns": True}]}, set())
        cloud = [p for p in pairs if "ip cloud" in p[0]]
        assert cloud == [("/ip cloud set ddns-enabled=yes", f"/ip cloud set ddns-enabled={'auto' if was == 'auto' else 'no'}")]
        for a, r in pairs:
            (a + r).encode("ascii")
            assert _balanced(a) and _balanced(r)


def test_dns_static_scripts():
    """Static DNS records (dnsrec): ASCII, balanced, everything with the comment mtc-dns."""
    from mtcontroller import dnsrec

    want = [{"name": "server.firma.local", "type": "A", "value": "10.20.95.10"},
            {"name": "tisk.firma.local", "type": "CNAME", "value": "server.firma.local"},
            {"name": "nas.firma.local", "type": "A", "value": "10.20.95.12"}]
    inv = {"dns_static": [{"name": "nas.firma.local", "address": "10.20.95.12", "comment": "ručně"},
                          {"name": "x.firma.local", "address": "10.0.0.9", "comment": "mtc-dns"},
                          {"name": "server.firma.local", "address": "10.0.0.1", "comment": "mtc-dns"}]}
    pairs, _ch = dnsrec.reconcile(inv, want)
    assert pairs
    for a, r in pairs:
        for ln in (a, r):
            ln.encode("ascii")
            assert _balanced(ln), ln
            if ln:
                assert "mtc-dns" in ln, ln


def test_s2s_scripts():
    """WireGuard between sites (s2s): gateway scripts and reconcile – ASCII, balanced, everything with the comment mtc-s2s / mtc-fw."""
    from mtcontroller import s2s
    from test_s2s import _end

    for s in (s2s.watch_script({"s2s-brno-a": "gw-brno.firma.cz"}, {"s2s-brno-a": "mtc-wan1s"}),
              s2s.fail_script({"s2s-brno-a": "10.255.0.2"}, {"s2s-brno-a": 3}, {"s2s-brno-a": 10})):
        s.encode("ascii")
        assert _balanced(s), s
    inv = {"fw_filter": [], "fw_nat": [], "fw_mangle": [], "wg": [], "wg_peers": [], "routes_static": []}
    pairs, _ch = s2s.reconcile(inv, [_end()], set())
    for a, r in pairs:
        for ln in (a, r):
            ln.encode("ascii")
            assert _balanced(ln), ln
            if ln:
                assert "mtc-s2s" in ln or "mtc-fw" in ln or "s2s-" in ln, ln


def test_restore_script_lines():
    """Restore script from a backup (backup.restore_script): ASCII, every line balanced, every command protected."""
    from mtcontroller import backup
    from test_restore import EXPORT

    out = backup.restore_script(EXPORT, identity="X", serial="Y", taken_at="z", admin_password="Obnova-123456")
    out.encode("ascii")
    for ln in out.splitlines():
        if ln.startswith("#"):
            continue
        assert _balanced(ln), ln
        if ln.startswith(":do {"):
            assert "on-error={ :global mtcObnova;" in ln, ln


def test_ipsec_scripts():
    """IPsec (ipsec.py): tunnel objects, certificates on the gateway, peer CA import – ASCII, balanced, everything marked
    mtc-ipsec / mtc-fw / ipsec-…; the secret only as a token."""
    from mtcontroller import ipsec
    from test_ipsec import _ca_pem, _t

    pem = _ca_pem()
    cert = _t(slug="az", auth="cert", secret=None, cert={"name": "mtc-ipsec-az-g1", "cn": "gw.firma.cz", "san": "DNS:gw.firma.cz"},
              peer_ca={"name": ipsec.peer_ca_name("az", pem), "pem": pem})
    for ts in ([_t()], [cert], [_t(auth="psk_xauth", xauth_user="u", xauth_secret="__MTC_IPSEC_XAUTH_" + "b" * 32 + "__")]):
        pairs, _ch = ipsec.reconcile({}, ts)
        for a, r in pairs:
            for ln in (a, r):
                ln.encode("ascii")
                assert _balanced(ln), ln
                if ln:
                    assert "mtc-ipsec" in ln or "mtc-fw" in ln or "ipsec-" in ln, ln
    assert _balanced(ipsec.CA_LINE) and ipsec.CA_LINE.startswith(":if (") and "private-key=yes" in ipsec.CA_LINE


def test_ipv6gw_lines():
    """Gateway IPv6: bootstrap and reconcile – ASCII, balanced."""
    from mtcontroller import ipv6gw
    from test_gwcfg import _build, managed_inv
    from test_ipv6gw import _gw

    for v in ({"mode": "pd", "request_address": True},
              {"mode": "static", "prefix": "2a00:1028:9000::/56", "address": "2a00:1028:1::2/64", "gateway": "fe80::1"}):
        m = _build(gw=_gw(v))
        v6 = m["gw"]["ipv6"]
        pairs, _ch = ipv6gw.reconcile(managed_inv(m), v6)
        for ln in ipv6gw.config_lines(v6) + [x for p in pairs for x in p]:
            ln.encode("ascii")
            assert _balanced(ln), ln


def test_revert_from_live_state():
    """B8: the revert restores the value from right before the change and leaves alone what someone fixed by hand
    after the change (on 2026-12-16 the revert overwrote the admin's fixes with values from the inventory)."""
    from mtcontroller import cmdcheck

    rv = ('/interface bridge port set [find bridge=bridge interface="ether16"] pvid=1 frame-types=admit-only-vlan-tagged\n'
          "/interface bridge set bridge pvid=1\n"
          '/system ntp client set enabled=no servers=""\n'
          '/interface bridge vlan add bridge=bridge vlan-ids=98 tagged="" untagged="" comment="mtc:v98"\n'
          ":foreach i in=[/interface ethernet find] do={\n"
          "/interface ethernet set $i disabled=no\n"
          "}\n"
          '/system script add name="mtc-x" source="a\\r\\n/interface bridge set bridge pvid=7"\n')
    before, after, src = routeros.guard_revert(rv)
    for s in (before, after, src):
        s.encode("ascii")
        assert _balanced(s), s
        assert cmdcheck.statements(s)
    # five properties: captured with type before the change, as text after it
    assert before.count('($mtcRvPre->"r') == 5 and after.count('($mtcRvPost->"r') == 5
    assert '($mtcRvPre->"r3") [/interface bridge get bridge pvid]' in before
    assert '[/system ntp client get servers]' in before
    assert '($mtcRvPost->"r1") [:tostr [/interface bridge port get [find bridge=bridge interface="ether16"] pvid]]' in after
    lines = src.splitlines()
    # after a restart (no variables) every step falls back to the inventory value
    assert lines[2] == ':if ([:typeof $mtcRvPre] != "array") do={ :set mtcRvPre [:toarray ""] }'
    r1 = next(ln for ln in lines if '"r1"' in ln)
    assert '[:tostr [/interface bridge port get [find bridge=bridge interface="ether16"] pvid]] != $a) do={ :log warning' in r1
    assert "pvid=$b } on-error={ /interface bridge port set" in r1 and r1.endswith('on-error={ :log warning "mtc: krok vraceni selhal" }')
    # the order of the revert stays; other commands each run on their own
    order = [i for i, ln in enumerate(lines) if '"r1"' in ln or '"r3"' in ln or "vlan add" in ln]
    assert order == sorted(order) and len(order) == 3
    assert ':do { /interface bridge vlan add bridge=bridge vlan-ids=98' in src
    # lines inside a block or inside a string literal stay as they are
    assert "\n/interface ethernet set $i disabled=no\n" in src
    assert ':do { /system script add name="mtc-x" source="a\\r\\n/interface bridge set bridge pvid=7" }' in src
    # the whole safe change: revert stored first, captures around the change, cleanup removes the variables
    body = routeros.safe_apply_body("/interface bridge set bridge pvid=93", rv, "https://c.example/r", "k", OPTS, 5)
    assert body.index('/system script add name="mtc-revert"') < body.index('($mtcRvPre->"r1")') \
        < body.index("/interface bridge set bridge pvid=93") < body.index('($mtcRvPost->"r1")')
    assert 'environment remove [find name=\\"mtcRvPre\\" or name=\\"mtcRvPost\\"]' in body
    assert body.count('environment remove [find name="mtcRvPre" or name="mtcRvPost"]') == 1
    assert 'environment remove [find name="mtcRvPre"' in routeros.CONFIRM_BODY
    # no set in the revert = nothing captured
    assert routeros.guard_revert("/interface bridge port remove [find interface=\"ether2\"]\n")[:2] == ("", "")
    # too long for a device script: the plain revert
    big = "".join(f'/interface bridge port set [find interface="ether{i}"] pvid=1\n' for i in range(400))
    assert routeros.guard_revert(big) == ("", "", big)


def test_revert_guard_on_switch_reconcile():
    """Every set in a real switch revert is guarded (the incident case: a new VLAN + ports back to access)."""
    from mtcontroller import switchcfg
    from test_switchcfg import INTENT, _managed_inv

    inv = _managed_inv()
    for b in inv["bridge_ports"]:
        if b["interface"] == "ether2":
            b.update({"pvid": "1", "frame-types": switchcfg.FT_TRUNK_TAGGED})
    inv["bridges"][0]["pvid"] = "93"
    r = switchcfg.reconcile(inv, switchcfg.build(inv, INTENT, {}, model_name="CRS326"))
    sets = [ln for ln in r["revert"].splitlines() if " set " in ln]
    assert sets
    _b, _a, src = routeros.guard_revert(r["revert"])
    assert not any(ln.startswith("/") for ln in src.splitlines())
    routeros.safe_apply_body(r["apply"], r["revert"], "https://c.example/r", "k", OPTS, 5)
