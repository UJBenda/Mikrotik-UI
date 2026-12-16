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
    # uvnitř literálu nesmí být neescapovaná uvozovka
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
        s.encode("ascii")  # RouterOS skripty musí být čisté ASCII


def test_stage2_embeds_checkin_source_escaped():
    s = routeros.adopt_stage2("https://c.example/api/checkin", "KEY_abc", OPTS)
    m = re.search(r'source=(".*")\n', s)
    assert m, s
    lit = m.group(1)
    # zdroj je jeden řádek s \r\n místo skutečných konců řádků
    assert "\n" not in lit and "\\r\\n" in lit
    assert "Bearer KEY_abc" in lit
    assert _balanced(lit)


def test_provision_restricts_to_controller():
    body = routeros.provision_body(P, OPTS)
    assert 'verify-server-certificate=yes' in body
    assert 'address="10.200.0.1/32"' in body  # servisní účet jen ze správy přes koncentrátor
    assert "/ip route add" not in body  # žádná routa – check-in nesmí skončit v tunelu
    assert 'in-interface="mtc-sstp" action=drop' in body  # zbytek z tunelu zahodit
    assert 'chain=forward in-interface="mtc-sstp" action=drop' in body  # z tunelu nikam dál
    assert "add-default-route=no" in body
    # dosud vypnuté www-ssl se otevře jen pro správu, ne pro celý svět
    assert ':if ($wasOff) do={ /ip service set www-ssl address="10.200.0.1/32" }' in body
    assert body.index("wasOff [/ip service get www-ssl disabled]") < body.index("www-ssl certificate=")
    # žádné interaktivní přístupy pro servisní účet
    assert "ssh" not in routeros.MTC_GROUP_POLICY and "winbox" not in routeros.MTC_GROUP_POLICY


def test_local_provision_without_tunnel():
    """Lokální režim: žádný SSTP, správa jen z adresy controlleru, nic se nezahazuje."""
    body = routeros.provision_body(PL, OPTS)
    assert "sstp-client add" not in body and 'sstp-client remove [find name="mtc-sstp"]' in body
    assert "in-interface" not in body and "action=drop" not in body
    assert 'chain=input src-address="192.168.88.10" protocol=tcp dst-port=$port action=accept comment="mtc: sprava REST"' in body
    assert 'address="192.168.88.10/32"' in body  # servisní účet i www-ssl jen z controlleru
    # bezpečný přesun na začátek (žádné „move before itself“)
    assert "($me->0) != ($all->0)" in body
    assert _balanced(body) and body.isascii()
    # tunelová varianta se nezměnila
    assert 'in-interface="mtc-sstp" action=drop' in routeros.provision_body(P, OPTS)


def test_https_certs_signed_by_local_ca(tmp_path):
    """RouterOS v7: tls-server certifikát bez CA nepodepíše („CA not found“) – podpis lokální CA."""
    from helpers import make_settings
    from mtcontroller.concentrator import concentrator_script

    st = make_settings(tmp_path)
    for s in (routeros.provision_body(P, OPTS), concentrator_script(st, st.tunnel.concentrators[0], "pw")):
        assert 'key-usage=key-cert-sign,crl-sign' in s and 'ca="mtc-ca"' in s
        assert s.index('/certificate sign "mtc-ca"') < s.index('ca="mtc-ca"')
        assert "private-key=yes" in s  # nedokončená šablona po chybě se nahradí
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
    assert "/ip settings set rp-filter=strict" in s        # zdroj logů a NetFlow nejde podvrhnout za jiné zařízení
    assert _balanced(s)
    s.encode("ascii")
    assert 'local-address="10.200.0.1"' in s and "port=8443" in s
    assert 'address=($ctrl . "/32")' in s
    assert 'key-type' in s and '[Rr][Ss][Aa]' in s  # SSTP jen s RSA certifikátem
    assert 'action=src-nat to-addresses="10.200.0.1"' in s
    # syslog ze zařízení na controller; přesun jen pravidla, které ještě není první (RouterOS jinak skončí chybou)
    assert 'action=dst-nat to-addresses=$ctrl to-ports=5514' in s and 'dst-port=5514 action=accept comment="mtc: syslog' in s
    # toky z bran (NetFlow) stejnou cestou jako logy
    assert 'action=dst-nat to-addresses=$ctrl to-ports=2055' in s and 'dst-port=2055 action=accept comment="mtc: netflow' in s
    assert s.count("($me->0) != $first") == 2 and " move [find comment" not in s


def test_scheduler_has_explicit_start_and_quiet_fetch():
    # RouterOS 7.24–7.24.4 nespouští scheduler s výchozím startem
    s = routeros.adopt_stage2("https://c.example/api/checkin", "K", OPTS)
    assert "start-date=[/system clock get date] start-time=00:00:00" in s
    src = routeros.checkin_source("https://c.example/api/checkin", "K", OPTS)
    assert "as-value]" in src  # výstup fetch se nehromadí ve skriptu


def test_firewall_move_skips_dynamic_rules(tmp_path):
    # výchozí konfigurace s fasttrackem má na začátku dynamické pravidlo,
    # před které RouterOS přesun odmítne → provisioning by selhal
    from helpers import make_settings
    from mtcontroller.concentrator import concentrator_script

    st = make_settings(tmp_path)
    for s in (routeros.provision_body(P, OPTS),
              concentrator_script(st, st.tunnel.concentrators[0], "heslo_123")):
        moves = [ln for ln in s.splitlines() if " move " in ln and not ln.lstrip().startswith("#")]
        assert moves
        for ln in moves:
            # cíl přesunu = první nedynamické pravidlo (přímo, nebo přes $first z find dynamic=no)
            assert "find dynamic=no]->0" in ln or ("destination=$first" in ln and "find dynamic=no]->0" in s), ln
        assert re.search(r"find\]\s*->", s) is None


def test_upgrade_scripts():
    for s in (routeros.wrap_command("https://c/api/checkin/ack?id=1", "K", routeros.upgrade_body("7.20.5"), OPTS,
                                    tail=routeros.upgrade_tail("7.20.5")),
              routeros.wrap_command("https://c/api/checkin/ack?id=2", "K", routeros.FIRMWARE_BODY, OPTS,
                                    tail=routeros.FIRMWARE_TAIL)):
        assert _balanced(s), s
        s.encode("ascii")
    # selhání RouterBOOT (často device-mode routerboard=no): důvod do /log a :error → příkaz skončí „failed“
    assert "device-mode get routerboard" in routeros.FIRMWARE_BODY and ':error "mtc: RouterBOOT upgrade selhal"' in routeros.FIRMWARE_BODY
    for bad in ("7.20.5; /system reset-configuration", "latest", "", '7.1"'):
        with pytest.raises(ValueError):
            routeros.upgrade_body(bad)
        with pytest.raises(ValueError):
            routeros.upgrade_tail(bad)


def test_takeover_scripts():
    """Převzetí do řízení (switchcfg): příkaz, bootstrap, potvrzení, sladění – ASCII a vyvážené."""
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
    # LACP na řízeném switchi (i nesousední porty): sladění i převzetí načisto
    bonded = {"bonds": [{"name": "bond-mtc1", "ports": ["ether2", "sfp1"], "mode": "trunk"}]}
    mb = switchcfg.build(t._managed_inv(), t.INTENT, bonded, model_name="CRS326")
    lacp = switchcfg.reconcile(t._managed_inv(), mb)
    undo = switchcfg.reconcile(t._bonded_inv(t._managed_inv(), mb), switchcfg.build(t._managed_inv(), t.INTENT, {}))
    assert 'comment="mtc"' in next(ln for ln in lacp["apply"].splitlines() if "bonding add" in ln)
    for s in (boot, cmd, conf, rec["apply"], rec["revert"], lacp["apply"], lacp["revert"], undo["apply"], undo["revert"],
              switchcfg.config_body(mb)):
        assert _balanced(s), s
        s.encode("ascii")
    # check-in hlásí běžící převzetí
    assert 'comment="mtc-takeover"' in routeros.checkin_source("https://c.example/api/checkin", "KEY", OPTS)


def test_gateway_scripts():
    """Řízená brána (gwcfg): bootstrap (DHCP, PPPoE ve VLAN, statická WAN) a sladění – ASCII a vyvážené."""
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
    # vše, co brána vytvoří, nese značku mtc (komentář nebo jméno)
    body = switchcfg.config_body(t._build())
    for ln in body.splitlines():
        if " add " in ln and not ln.startswith("#"):
            assert "mtc" in ln, ln


def test_default_config_scripts():
    """Výchozí konfigurace podle role a zónový firewall (defaults, fwmatrix) – ASCII a vyvážené."""
    from mtcontroller import defaults

    for role in defaults.ROLES:
        s = defaults.script(role, "https://c.example/enroll/KEY?role=" + role, OPTS)
        assert _balanced(s), role
        s.encode("ascii")
    s = defaults.one_liner("https://c.example/enroll/KEY/default/switch", OPTS)
    assert _balanced(s)
    s.encode("ascii")


def test_wifi_vlan_scripts():
    """Skript mtc-wifi-vlan na AP (VLAN rádií podle MAC) – ASCII, vyvážený, i s prázdnou tabulkou."""
    from mtcontroller import wificfg

    for table in ([{"mac": "0A:55:31:53:B9:2E", "ssid": "Firma", "pvid": 10, "tagged": [30, 40]},
                   {"mac": "08:55:31:53:B9:2F", "ssid": "Hoste", "pvid": 20, "tagged": []}], []):
        s = routeros.wrap_command("https://c.example/api/checkin/ack?id=11", "KEY", wificfg.cap_vlan_body(table), OPTS)
        assert _balanced(s), s
        s.encode("ascii")
        assert _balanced(wificfg.cap_vlan_source(table))


def test_identity_scripts():
    """Přejmenování zařízení a jména CAPsMANu na AP – ASCII, vyvážené, bez vložení příkazu."""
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
    """Logy ze zařízení: skript akce mtc (všechny úrovně) – ASCII, vyvážený."""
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
    """Jednořádkové příkazy pro terminál: za `}` následovaný dalším příkazem musí být `;`
    (jinak RouterOS: bad parameter /tool). Ověřeno na zařízení – chyba z praxe."""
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
    """Prázdný MikroTik (smazaná konfigurace): bridge + všechny ethernety + DHCP klient, čeká na
    adresu a NTP; zařízení s IP / DHCP klientem se nemění. Pořadí: síť → CA → adopce."""
    # device-mode: adopce nejdřív ověří, že zařízení smí fetch a scheduler, a srozumitelně to ohlásí
    g = routeros.device_mode_guard()
    assert _balanced(g) and g.isascii() and "device-mode get fetch" in g and "on-error={}" in g
    # nastavení, které si uživatel nezměnil, přijde prázdné → výchozí stav režimu (home = vypnuto)
    assert ':if ([:typeof $f] != "bool") do={ :set f ($m != "home") }' in g and '[:typeof $s] = "str"' in g
    # doporučí povolit jen to potřebné, ne celé zařízení přepnout na advanced
    assert "update fetch=yes scheduler=yes" in g and "mode=advanced" not in g
    line = routeros.adopt_one_liner("https://c.test", "tok", routeros.FetchOpts(check_certificate="yes"))
    assert line.startswith("{ :local mtcdm true;") and line.index(":error") < line.index("/tool fetch") and _balanced(line)
    b = routeros.net_bootstrap_body(["tik.cesnet.cz", "x; /system reset"])
    assert b.startswith(':if ([:len [/ip address find]] = 0 && [:len [/ip dhcp-client find]] = 0) do={')
    assert 'comment="mtc bootstrap"' in b and "/ip dhcp-client add interface=bridge" in b
    assert 'status="bound"' in b and ':error "mtc: DHCP' in b
    assert 'servers="tik.cesnet.cz"' in b and "reset" not in b  # neplatné jméno NTP se zahodí
    line = routeros.adopt_one_liner("https://c.example", "T", OPTS_CA, ["pool.ntp.org"])
    assert line.index("dhcp-client add") < line.index("mtc-ca.crt") < line.index("/adopt/T")


def test_device_trust_line():
    """`mtc-admin device-trust`: CA controlleru na jeden řádek pro terminál zařízení."""
    opts = routeros.FetchOpts("yes-without-crl", "http://192.168.77.80/mtc-ca.crt", "ab" * 32)
    line = "{ " + routeros._one_line(routeros.trust_ca_body(opts)) + " }"
    assert "\n" not in line and line.isascii() and _balanced(line)
    assert f'fingerprint="{"ab" * 32}"' in line and "trusted=yes" in line


def test_q_rejects_trailing_newline():
    """„$“ v re.match sedí i před koncovým \\n – hodnota s novým řádkem na konci nesmí do skriptu projít."""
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
    # jméno mimo vzor (vložení příkazu) neprojde
    with pytest.raises(ValueError):
        routeros.winbox_cleanup('mtc-wbx-a-0000"]; /user remove [find')


def test_wan_scenario_scripts():
    """Scénáře více linek (wanscen): ASCII, vyvážené, vše označené mtc-wan; návrat uklidí totéž."""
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
        # plán musí jít obalit do skriptu s návratem (řádky pro q_source)
        routeros.safe_apply_body(g["apply"], g["revert"], "https://c.example/r", "k", OPTS, 5)
        routeros.safe_apply_body(g["revert"], g["apply"], "https://c.example/r", "k", OPTS, 5)
        assert "/routing table remove" in g["revert"] and "/system script remove" in g["revert"]


def test_vpn_peer_scripts():
    """Klient VPN: přidání / zrušení – ASCII, vyvážené, vše s komentářem mtc-vpn, PSK jen jako token."""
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
    """Hlídání klientů VPN na bráně a doplňky klienta (limit, doba): ASCII, vyvážené."""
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
    """IP Cloud (DDNS) pro VPN: zapnutí ve sladění brány, návrat na původní stav; /ip cloud nemá komentář."""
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
    """Statické záznamy DNS (dnsrec): ASCII, vyvážené, vše s komentářem mtc-dns."""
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
    """WireGuard mezi lokalitami (s2s): skripty brány a sladění – ASCII, vyvážené, vše s komentářem mtc-s2s / mtc-fw."""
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


def test_ipv6gw_lines():
    """IPv6 brány: bootstrap i sladění – ASCII, vyvážené."""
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
