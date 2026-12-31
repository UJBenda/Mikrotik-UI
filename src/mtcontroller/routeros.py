"""Generating RouterOS v7 scripts (.rsc) the device downloads and imports.

Principles:
- All values put into a script go through `q()` (escaping for "...").
  Inputs from outside (serial number, model) are not put into scripts at all.
- Every script is wrapped in `{ ... }` so :local variables apply to the whole file.
- Everything the controller creates on the device has a name or comment starting with "mtc", so it can be found and
  removed unambiguously (deprovision).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Policies of the check-in script and its scheduler: they must be enough for provisioning
# (users, services, certificate, firewall, fetch), but without interactive access.
SCRIPT_POLICY = "ftp,reboot,read,write,policy,test,password,sensitive"
# Group of the controller service account: only API/REST, no SSH/Winbox/web login.
MTC_GROUP_POLICY = "read,write,policy,test,reboot,sensitive,api,rest-api,ftp"
MTC_GROUP_POLICY_FALLBACK = "read,write,policy,test,reboot,sensitive,api,web,ftp"

SSTP_IFACE = "mtc-sstp"
REST_CERT = "mtc-rest"
API_USER = "mtc-ctl"

_SAFE = re.compile(r"^[\x20-\x7e]*$")


def q(value: str) -> str:
    """RouterOS string literal ("...") with escaping."""
    # fullmatch, not match: "$" in a regular expression also matches before a trailing \n, so "abc\n" would pass and break the script line
    if not _SAFE.fullmatch(value):
        raise ValueError("do RouterOS skriptu lze vložit jen tisknutelné ASCII")
    out = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("?", "\\?")
    return f'"{out}"'


LOCAL_CA = "mtc-ca"


def signed_cert(name: str, common_name: str) -> str:
    """Script: certificate for HTTPS signed by a local CA on the device.

    RouterOS v7 refuses to sign a certificate with key-usage=tls-server without a CA ("failure: CA not found") – only a
    certificate with key-cert-sign may be self-signed. So first a local CA `mtc-ca` is created and the server certificate
    is signed by it. The controller pins the certificate by fingerprint anyway. Unfinished templates (without a private
    key, e.g. after a failed signing) are replaced."""
    n, ca = q(name), q(LOCAL_CA)
    return f""":if ([:len [/certificate find name={ca} private-key=yes]] = 0) do={{
  /certificate remove [find name={ca}]
  /certificate add name={ca} common-name={ca} key-size=prime256v1 days-valid=3650 key-usage=key-cert-sign,crl-sign
  /certificate sign {ca}
  :delay 5s
}}
:if ([:len [/certificate find name={n} private-key=yes]] = 0) do={{
  /certificate remove [find name={n}]
  /certificate add name={n} common-name={q(common_name)} key-size=prime256v1 days-valid=3650 key-usage=tls-server
  /certificate sign {n} ca={ca}
  :delay 5s
}}
"""


def q_source(source: str) -> str:
    """Literal for a script's `source=` – multi-line text."""
    lines = source.strip("\n").split("\n")
    for ln in lines:
        if not _SAFE.fullmatch(ln):
            raise ValueError("zdroj skriptu musí být tisknutelné ASCII")
    body = "\\r\\n".join(
        ln.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("?", "\\?")
        for ln in lines
    )
    return f'"{body}"'


@dataclass(frozen=True)
class FetchOpts:
    check_certificate: str = "yes-without-crl"
    # the controller's own CA (local mode without a public certificate): the device downloads it
    # over HTTP and keeps it only when the SHA-256 fingerprint embedded in the script matches
    ca_url: str = ""
    ca_fp: str = ""

    @property
    def verify_sstp(self) -> str:
        return "no" if self.check_certificate == "no" else "yes"


_CA_CACHE: dict[str, tuple[float, str]] = {}


def ca_fingerprint(path) -> str:
    """SHA-256 fingerprint (DER) of a PEM certificate – the same format as `fingerprint` in RouterOS."""
    import base64
    import hashlib
    import os

    key = str(path)
    mtime = os.stat(key).st_mtime
    hit = _CA_CACHE.get(key)
    if hit and hit[0] == mtime:
        return hit[1]
    pem = open(key, encoding="ascii").read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise ValueError(f"{key}: chybí certifikát v PEM")
    fp = hashlib.sha256(base64.b64decode("".join(m.group(1).split()))).hexdigest()
    _CA_CACHE[key] = (mtime, fp)
    return fp


def fetch_opts(settings) -> FetchOpts:
    """Options for /tool fetch on the device by the configuration (verification, own CA)."""
    cc = settings.security.device_check_certificate
    ca = settings.security.device_ca_file
    if not ca or cc == "no":
        return FetchOpts(cc)
    return FetchOpts(cc, f"http://{settings.web.checkin_host}/mtc-ca.crt", ca_fingerprint(ca))


def trust_ca_body(opts: FetchOpts) -> str:
    """Installs the controller CA if it is missing on the device. It is downloaded over HTTP, so the fingerprint is verified;
    anything else the import added is deleted right away. Trust (`trusted=yes`) is also set for a CA that is on the device
    but stopped being trusted."""
    if not opts.ca_url:
        return ""
    if not re.fullmatch(r"[0-9a-f]{64}", opts.ca_fp):
        raise ValueError("ca_fp musí být SHA-256 hex")
    return f""":if ([:len [/certificate find fingerprint={q(opts.ca_fp)}]] = 0) do={{
  :local before [/certificate find]
  :do {{
    /tool fetch url={q(opts.ca_url)} dst-path="mtc-ca.crt"
    :delay 1s
    /certificate import file-name="mtc-ca.crt" passphrase=""
  }} on-error={{ :log warning "mtc: CA controlleru nejde stahnout" }}
  /file remove [find name="mtc-ca.crt"]
  :foreach c in=[/certificate find] do={{
    :if ([:len [:find $before $c]] = 0 && [/certificate get $c fingerprint] != {q(opts.ca_fp)}) do={{
      /certificate remove $c
      :log error "mtc: stazena CA nesouhlasi s otiskem - odstranena"
    }}
  }}
}}
:do {{ /certificate set [find fingerprint={q(opts.ca_fp)}] trusted=yes }} on-error={{}}
"""


# --- adopce ------------------------------------------------------------------


DEVICE_MODE_HINT = ("mtc: device-mode zarizeni blokuje fetch nebo scheduler. Spust: "
                    "/system/device-mode/update fetch=yes scheduler=yes  - a do 5 minut potvrd stiskem tlacitka "
                    "reset/mode nebo odpojenim napajeni. Po nabehnuti vloz prikaz adopce znovu.")
# default state of features by mode (RouterOS 7.17+): home has fetch and scheduler off, basic/advanced/rose on
_DM_ON = ':if ([:typeof $X] = "str") do={ :set X ($X = "yes" || $X = "true") }; :if ([:typeof $X] != "bool") do={ :set X ($m != "home") }'


def device_mode_guard() -> str:
    """RouterOS 7.13+: device-mode can forbid /tool fetch and scheduler, without which neither adoption nor check-in works
    (since 7.17 home routers come with the home mode from the factory). A device-mode change must be confirmed physically
    by someone (button / power), so the script only reports it understandably instead of a bare "not allowed by
    device-mode".
    A value the user did not change can come empty – then the mode's default state applies. Older versions do not have
    the item – it passes. It recommends allowing only fetch and scheduler, not switching the whole device to advanced."""
    return (':local mtcdm true; :do { :local m [/system device-mode get mode]; '
            ':local f [/system device-mode get fetch]; :local s [/system device-mode get scheduler]; '
            + _DM_ON.replace("X", "f") + "; " + _DM_ON.replace("X", "s") + '; :set mtcdm ($f && $s) } '
            f'on-error={{}}; :if (!$mtcdm) do={{ :put {q(DEVICE_MODE_HINT)}; :log error {q(DEVICE_MODE_HINT)}; '
            f':error {q(DEVICE_MODE_HINT)} }}')


def net_bootstrap_body(ntp: list[str] | None = None) -> str:
    """An empty device (configuration wiped, no IP): a bridge with all ethernets, a DHCP client on the bridge, waits for an
    address and syncs the time via NTP (without an RTC it starts in 1970 and verifying the controller certificate would
    fail). A device that already has some IP / DHCP client is left alone. Everything with the comment `mtc bootstrap`;
    the bridge name as in the role default configuration."""
    if ntp is None:
        from . import regional
        ntp = regional.ntp_servers()
    servers = ",".join(h for h in ntp if re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", h)) or "pool.ntp.org"
    return f""":if ([:len [/ip address find]] = 0 && [:len [/ip dhcp-client find]] = 0) do={{
  :log warning "mtc: zarizeni nema IP - zakladni nastaveni (bridge + DHCP klient)"
  :if ([:len [/interface bridge find name="bridge"]] = 0) do={{ /interface bridge add name=bridge comment="mtc bootstrap" }}
  :foreach p in=[/interface ethernet find] do={{
    :if ([:len [/interface bridge port find interface=[/interface ethernet get $p name]]] = 0) do={{
      /interface bridge port add bridge=bridge interface=$p comment="mtc bootstrap"
    }}
  }}
  /ip dhcp-client add interface=bridge use-peer-dns=yes add-default-route=yes comment="mtc bootstrap" disabled=no
  :local n 0
  :while ($n < 60 && [:len [/ip dhcp-client find where status="bound"]] = 0) do={{ :delay 1s; :set n ($n + 1) }}
  :if ([:len [/ip dhcp-client find where status="bound"]] = 0) do={{
    :log error "mtc: DHCP nepridelil adresu - zkontroluj kabel a DHCP server"
    :error "mtc: DHCP nepridelil adresu"
  }}
  /system ntp client set enabled=yes servers={q(servers)}
  :set n 0
  :while ($n < 30 && [/system ntp client get status] != "synchronized") do={{ :delay 1s; :set n ($n + 1) }}
  :if ([/system ntp client get status] != "synchronized") do={{ :log warning "mtc: NTP zatim nesynchronizovano - pokracuji" }}
}}
"""


def adopt_one_liner(base_url: str, token: str, opts: FetchOpts, ntp: list[str] | None = None) -> str:
    """The line the technician pastes into the MikroTik terminal. On an empty device first the basic network
    (net_bootstrap_body), then the controller CA and the adoption."""
    url = f"{base_url}/adopt/{token}"
    line = (f"/tool fetch url={q(url)} dst-path=\"mtc-adopt.rsc\" "
            f"check-certificate={opts.check_certificate}; :delay 2s; "
            f"/import file-name=\"mtc-adopt.rsc\"")
    # commands on one line in a block must be separated by `;` (otherwise RouterOS: bad parameter /tool)
    parts = [device_mode_guard(), _one_line(net_bootstrap_body(ntp))]
    if opts.ca_url:
        parts.append(_one_line(trust_ca_body(opts)))
    return "{ " + "; ".join(parts + [line]) + " }"


def _one_line(script: str) -> str:
    """A multi-line script on one line for pasting into the terminal (line ends → `;`)."""
    out = []
    for ln in script.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        if out and not out[-1].endswith("{") and not ln.startswith("}"):
            out[-1] += ";"
        out.append(ln)
    return " ".join(out)


def adopt_stage1(register_url: str, opts: FetchOpts, role: str | None = None) -> str:
    """Step 1: finds out the device identity and registers it. It imports the response (step 2)
    right away."""
    if role is not None and not re.fullmatch(r"[a-z_]{1,20}", role):
        raise ValueError("neplatná role")
    role_json = f',\\"role\\":\\"{role}\\"' if role else ""
    return f"""# MikroTik controller - adopce, krok 1
{{
:local serial ""
:do {{ :set serial [/system routerboard get serial-number] }} on-error={{}}
:if ($serial = "") do={{ :do {{ :set serial [/system license get system-id] }} on-error={{}} }}
:if ($serial = "") do={{ :error "mtc: nelze zjistit seriove cislo" }}
:local model ""
:do {{ :set model [/system routerboard get model] }} on-error={{}}
:if ($model = "") do={{ :set model [/system resource get board-name] }}
:local ver [/system resource get version]
:local mac ""
:do {{ :set mac [/interface ethernet get [find default-name="ether1"] mac-address] }} on-error={{}}
:local body ("{{\\"serial\\":\\"" . $serial . "\\",\\"model\\":\\"" . $model . "\\",\\"version\\":\\"" . $ver . "\\",\\"mac\\":\\"" . $mac . "\\"{role_json}}}")
/file remove [find name="mtc-stage2.rsc"]
/tool fetch url={q(register_url)} http-method=post http-header-field="Content-Type: application/json" http-data=$body dst-path="mtc-stage2.rsc" check-certificate={opts.check_certificate}
:delay 2s
/import file-name="mtc-stage2.rsc"
/file remove [find name="mtc-stage2.rsc"]
/file remove [find name="mtc-adopt.rsc"]
}}
"""


# version of the mtc-checkin script; an older one (reporting a lower `sv`) the controller reinstalls on the device once
CHECKIN_REV = 2


def checkin_source(checkin_url: str, key: str, opts: FetchOpts, cmd_file: str = "mtc-cmd.rsc") -> str:
    """Source of the mtc-checkin script (run by the scheduler every minute).
    `cmd_file` other than the default = an immediate check-in triggered by the controller (it must not delete the command
    file of the scheduled run)."""
    if not re.fullmatch(r"mtc-[a-z]+\.rsc", cmd_file):
        raise ValueError("neplatný soubor příkazu")
    # if the controller CA is missing (deleted, untrusted), it is put back – only with the same fingerprint
    heal = "".join(f"  {ln}\n" for ln in trust_ca_body(opts).splitlines())
    return f""":local url {q(checkin_url)}
:local hdr {q("Content-Type: application/json,Authorization: Bearer " + key)}
:local sstp "none"
:do {{ :if ([/interface sstp-client get [find name="{SSTP_IFACE}"] running]) do={{ :set sstp "up" }} else={{ :set sstp "down" }} }} on-error={{}}
:local fp ""
:do {{ :set fp [/certificate get [find name="{REST_CERT}"] fingerprint] }} on-error={{}}
:local ver [/system resource get version]
:local up [/system resource get uptime]
:local cpu [/system resource get cpu-load]
# 1 = bezi prevzeti do rizeni (bootstrap po resetu ceka na potvrzeni)
:local tk 0
:if ([:len [/system script find name="mtc-revert" comment="mtc-takeover"]] > 0) do={{ :set tk 1 }}
:local body ("{{\\"version\\":\\"" . $ver . "\\",\\"uptime\\":\\"" . $up . "\\",\\"cpu\\":" . $cpu . ",\\"sstp\\":\\"" . $sstp . "\\",\\"fp\\":\\"" . $fp . "\\",\\"tk\\":" . $tk . ",\\"sv\\":{CHECKIN_REV}}}")
/file remove [find name="{cmd_file}"]
:do {{
  :local r [/tool fetch url=$url http-method=post http-header-field=$hdr http-data=$body dst-path="{cmd_file}" check-certificate={opts.check_certificate} as-value]
  :delay 1s
  /import file-name="{cmd_file}"
}} on-error={{
  :log warning "mtc: check-in selhal"
{heal}}}
/file remove [find name="{cmd_file}"]
"""


def checkin_install(checkin_url: str, key: str, opts: FetchOpts) -> str:
    """Installation of the mtc-checkin script and its scheduler (adoption and the takeover bootstrap)."""
    src = checkin_source(checkin_url, key, opts)
    return f"""/system scheduler remove [find name="mtc-checkin"]
/system script remove [find name="mtc-checkin"]
/system script add name="mtc-checkin" policy={SCRIPT_POLICY} dont-require-permissions=no comment="mtc" source={q_source(src)}
# explicitni start: RouterOS 7.24-7.24.4 nespousti scheduler s vychozim datem/casem startu
/system scheduler add name="mtc-checkin" interval=1m start-date=[/system clock get date] start-time=00:00:00 policy={SCRIPT_POLICY} comment="mtc" on-event="/system script run mtc-checkin"
"""


def adopt_stage2(checkin_url: str, key: str, opts: FetchOpts) -> str:
    """Step 2 (response to the registration): installs the check-in script and the scheduler."""
    return f"""# MikroTik controller - adopce, krok 2
{{
{checkin_install(checkin_url, key, opts).rstrip()}
:log info "mtc: zarizeni zaregistrovano, ceka na schvaleni v controlleru"
:execute script="/system script run mtc-checkin"
}}
"""


def error_script(message: str) -> str:
    return f'{{ :log error {q("mtc: " + message)}; :error {q("mtc: " + message)} }}\n'


NOTHING = "# mtc: nic k provedeni\n"


# --- commands -------------------------------------------------------------------


def wrap_command(ack_url: str, key: str, body: str, opts: FetchOpts, tail: str = "") -> str:
    """Wraps a command body: reports `failed` on an error, otherwise `done`.
    `tail` runs only after the result is sent (reboot, cleanup after deprovision)."""
    return f"""{{
:local ok true
:do {{
{body.rstrip()}
}} on-error={{ :set ok false }}
:local st "done"
:if (!$ok) do={{ :set st "failed" }}
:do {{ :local a [/tool fetch url=({q(ack_url + "&status=")} . $st) http-method=post http-header-field={q("Authorization: Bearer " + key)} output=none check-certificate={opts.check_certificate} as-value] }} on-error={{ :log warning "mtc: ack selhal" }}
{tail.rstrip()}
}}
"""


@dataclass(frozen=True)
class ProvisionParams:
    # the address management comes to the device from: the concentrator translates
    # (src-nat) the controller to its tunnel address, see concentrator.py
    mgmt_source: str
    connect_host: str
    sstp_user: str
    sstp_password: str
    api_password: str
    # local mode: no tunnel, management directly from the controller address in the LAN
    local: bool = False


def provision_body(p: ProvisionParams, opts: FetchOpts) -> str:
    """Creates the SSTP tunnel, the API service account, the certificate for REST and a firewall that lets only management
    from the concentrator out of the tunnel. Idempotent.

    No route is added on the device: management comes from the concentrator's tunnel address (directly connected via
    PPP), so check-in and other traffic keep taking the normal path.

    Local mode (`p.local`): no tunnel; a possible old `mtc-sstp` is removed and the firewall only allows management from
    the controller address in the LAN."""
    ctrl = p.mgmt_source
    if p.local:
        tunnel = ""
        fw = _LOCAL_FW.format(ctrl=q(ctrl))
    else:
        tunnel = (f'/interface sstp-client add name="{SSTP_IFACE}" connect-to={q(p.connect_host)} port=443 '
                  f'user={q(p.sstp_user)} password={q(p.sstp_password)} verify-server-certificate={opts.verify_sstp} '
                  'add-sni=yes add-default-route=no dial-on-demand=no profile=default-encryption '
                  'authentication=mschap2 comment="mtc" disabled=no\n')
        fw = _TUNNEL_FW.format(ctrl=q(ctrl), iface=SSTP_IFACE)
    return f""":log info "mtc: provisioning zacina"
/interface sstp-client remove [find name="{SSTP_IFACE}"]
{tunnel}/ip route remove [find comment="mtc"]
{signed_cert(REST_CERT, p.sstp_user)}:local wasOff [/ip service get www-ssl disabled]
/ip service set www-ssl certificate="{REST_CERT}" disabled=no
# www-ssl dosud vypnute = nikdo ho nepouzival: povolit jen ze spravy (neotevrit WebFig do sveta)
:if ($wasOff) do={{ /ip service set www-ssl address={q(ctrl + "/32")} }}
# ma-li www-ssl omezene adresy, pridej controller (jinak by REST pres tunel nesel)
:do {{
  :local allowed [/ip service get www-ssl address]
  :if ([:len $allowed] > 0 && [:len [:find $allowed {q(ctrl + "/32")}]] = 0) do={{
    /ip service set www-ssl address=($allowed, {q(ctrl + "/32")})
  }}
}} on-error={{ :log warning "mtc: nepodarilo se doplnit adresu controlleru do www-ssl" }}
:if ([:len [/user group find name="mtc"]] = 0) do={{
  :do {{ /user group add name="mtc" policy={MTC_GROUP_POLICY} comment="mtc" }} on-error={{ /user group add name="mtc" policy={MTC_GROUP_POLICY_FALLBACK} comment="mtc" }}
}} else={{
  :do {{ /user group set [find name="mtc"] policy={MTC_GROUP_POLICY} }} on-error={{ /user group set [find name="mtc"] policy={MTC_GROUP_POLICY_FALLBACK} }}
}}
:if ([:len [/user find name="{API_USER}"]] = 0) do={{
  /user add name="{API_USER}" group="mtc" password={q(p.api_password)} address={q(ctrl + "/32")} comment="mtc"
}} else={{
  :if ([/user get [find name="{API_USER}"] comment] != "mtc") do={{ :error "mtc: uzivatel {API_USER} existuje a nepatri controlleru" }}
  /user set [find name="{API_USER}"] group="mtc" password={q(p.api_password)} address={q(ctrl + "/32")}
}}
{fw}:log info "mtc: provisioning hotov"
"""


# firewall for management through the tunnel: from the tunnel only management from the concentrator, drop the rest
_TUNNEL_FW = """:local port [/ip service get www-ssl port]
/ip firewall filter remove [find comment~"^mtc:"]
/ip firewall filter add chain=input in-interface="{iface}" src-address={ctrl} protocol=tcp dst-port=$port action=accept comment="mtc: sprava REST"
/ip firewall filter add chain=input in-interface="{iface}" src-address={ctrl} protocol=icmp action=accept comment="mtc: sprava ping"
/ip firewall filter add chain=input in-interface="{iface}" action=drop comment="mtc: drop tunnel"
/ip firewall filter add chain=forward in-interface="{iface}" action=drop comment="mtc: drop tunnel forward"
# pravidla na zacatek; dynamicka (napr. fasttrack dummy) preskocit - pred ne nejde presouvat
:if ([:len [/ip firewall filter find dynamic=no]] > 4) do={{
  /ip firewall filter move [find comment="mtc: drop tunnel forward"] destination=([/ip firewall filter find dynamic=no]->0)
  /ip firewall filter move [find comment="mtc: drop tunnel"] destination=([/ip firewall filter find dynamic=no]->0)
  /ip firewall filter move [find comment="mtc: sprava ping"] destination=([/ip firewall filter find dynamic=no]->0)
  /ip firewall filter move [find comment="mtc: sprava REST"] destination=([/ip firewall filter find dynamic=no]->0)
}}
"""

# local mode: allow management from the controller address (from any interface), drop nothing –
# the rest of the device firewall stays as the admin has it
_LOCAL_FW = """:local port [/ip service get www-ssl port]
/ip firewall filter remove [find comment~"^mtc:"]
/ip firewall filter add chain=input src-address={ctrl} protocol=tcp dst-port=$port action=accept comment="mtc: sprava REST"
/ip firewall filter add chain=input src-address={ctrl} protocol=icmp action=accept comment="mtc: sprava ping"
:foreach c in={{"mtc: sprava ping"; "mtc: sprava REST"}} do={{
  :local me [/ip firewall filter find comment=$c]
  :local all [/ip firewall filter find dynamic=no]
  :if ([:len $me] > 0 && [:len $all] > 0 && ($me->0) != ($all->0)) do={{
    /ip firewall filter move ($me->0) destination=($all->0)
  }}
}}
"""


def switch_concentrator_body(connect_host: str) -> str:
    return (f'/interface sstp-client set [find name="{SSTP_IFACE}"] connect-to={q(connect_host)}\n'
            f':log warning {q("mtc: prepnuto na koncentrator " + connect_host)}\n')


REBOOT_TAIL = ':execute ":delay 5s; /system reboot"\n'

DEPROVISION_TAIL = f""":log warning "mtc: odebrani ze spravy controlleru"
/ip firewall filter remove [find comment~"^mtc:"]
/ip route remove [find comment="mtc"]
/interface sstp-client remove [find name="{SSTP_IFACE}"]
/user remove [find name="{API_USER}" comment="mtc"]
/user remove [find comment="mtc user"]
/user group remove [find name="mtc" comment="mtc"]
/system scheduler remove [find name="mtc-checkin"]
/system script remove [find name="mtc-checkin"]
/system scheduler remove [find name="mtc-confirm"]
/system script remove [find name="mtc-confirm-tick"]
/system script remove [find name="mtc-revert"]
/system scheduler remove [find name="mtc-reverted"]
"""


# --- aktualizace -----------------------------------------------------------------

_VERSION = re.compile(r"^\d+\.\d+(\.\d+)?(beta\d+|rc\d+)?$")


def upgrade_body(version: str) -> str:
    """Verifies that the device offers exactly the approved version in its channel.
    The installation itself (download + restart) is in upgrade_tail() only after the ack is sent."""
    if not _VERSION.match(version):
        raise ValueError(f"neplatná verze {version!r}")
    v = q(version)
    return f""":log info ("mtc: kontrola aktualizace na " . {v})
/system package update check-for-updates once
:local i 0
:while ($i < 30 && [:len [/system package update get latest-version]] = 0) do={{ :delay 1s; :set i ($i + 1) }}
:delay 3s
:local lv [/system package update get latest-version]
:if ([/system package update get installed-version] = {v}) do={{ :log info ("mtc: " . {v} . " uz je nainstalovana") }} else={{
  :if ($lv != {v}) do={{ :error ("mtc: zarizeni nabizi " . $lv . ", schvaleno " . {v}) }}
}}
:log warning ("mtc: aktualizace RouterOS na " . {v} . " - stazeni a restart")
"""


def upgrade_tail(version: str) -> str:
    """install = download + restart; :execute so the script manages to finish and the ack goes out. Only if the version is
    not installed yet (repeated delivery)."""
    if not _VERSION.match(version):
        raise ValueError(f"neplatná verze {version!r}")
    return (f':if ([/system package update get installed-version] != {q(version)}) do={{\n'
            f'  :execute ":delay 5s; /system package update install"\n'
            f'}}\n')


FIRMWARE_BODY = """:local cur [/system routerboard get current-firmware]
:local up [/system routerboard get upgrade-firmware]
:if ($cur = $up) do={ :log info ("mtc: RouterBOOT " . $cur . " je aktualni") } else={
  :log warning ("mtc: RouterBOOT " . $cur . " -> " . $up . ", nasleduje restart")
  :do { /system routerboard upgrade } on-error={
    :local dm "?"
    :do { :set dm [/system device-mode get routerboard] } on-error={}
    :log error ("mtc: /system routerboard upgrade selhal, device-mode routerboard=" . $dm)
    :error "mtc: RouterBOOT upgrade selhal"
  }
}
"""

# restart only when RouterBOOT really changes (the new one loads only after a restart)
FIRMWARE_TAIL = """:do {
  :if ([/system routerboard get current-firmware] != [/system routerboard get upgrade-firmware]) do={
    :execute ":delay 5s; /system reboot"
  }
} on-error={}
"""


# --- safe application of changes (commit-confirm) ---------------------------------------

SAFE_REVERT = "mtc-revert"
SAFE_TICK = "mtc-confirm-tick"
SAFE_SCHED = "mtc-confirm"
SAFE_REPORT = "mtc-reverted"     # repeats the report of a revert until the controller gets it
REPORT_TRIES = 1440              # once a minute, a day at most


def _cleanup_safe() -> str:
    return (f'/system scheduler remove [find name="{SAFE_SCHED}"]\n'
            f'/system script remove [find name="{SAFE_TICK}"]\n'
            f'/system script remove [find name="{SAFE_REVERT}"]\n'
            ':do { /system script environment remove [find name="mtcRvPre" or name="mtcRvPost"] } on-error={}\n')


# a revert `set` line: menu path, optional selector, key=value pairs
_RV_SET = re.compile(r'^(/[a-z0-9-]+(?: [a-z0-9-]+)*) set (.+)$')
_RV_SEL = re.compile(r'^(\[find(?:[^\]"]|"(?:[^"\\]|\\.)*")*\]|[A-Za-z0-9_.-]+) ')
_RV_KV = re.compile(r'([a-z0-9-]+)=("(?:[^"\\]|\\.)*"|[^\s"]+)(?:\s+|$)')
GUARD_MAX = 48000  # longer revert sources are not guarded (the device script size)


def _top_level_lines(script: str) -> list[tuple[str, bool]]:
    """Lines of a script with a flag: a whole command on its own line (outside a block and a string literal)."""
    out, depth, in_str = [], 0, False
    for ln in script.splitlines():
        top_start = depth == 0 and not in_str
        i = 0
        while i < len(ln):
            ch = ln[i]
            if in_str:
                if ch == "\\":
                    i += 1
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth -= 1
            i += 1
        out.append((ln, top_start and depth == 0 and not in_str and ln.startswith("/")))
    return out


def _parse_set(line: str) -> tuple[str, str, list[tuple[str, str]]] | None:
    m = _RV_SET.match(line)
    if not m:
        return None
    path, rest = m.group(1), m.group(2)
    for sel, kvs in ((None, rest), *(((x.group(1), rest[x.end():]),) if (x := _RV_SEL.match(rest)) else ())):
        pairs, pos = [], 0
        while pos < len(kvs):
            kv = _RV_KV.match(kvs, pos)
            if not kv:
                break
            pairs.append((kv.group(1), kv.group(2)))
            pos = kv.end()
        if pairs and pos == len(kvs) and (sel is None or "=" not in sel or sel.startswith("[")):
            return path, sel or "", pairs
    return None


def guard_revert(revert: str) -> tuple[str, str, str]:
    """Revert built from the live state (B8 after 2026-12-16) → (before the change, after the change, revert source).

    For every `set` in the revert the device itself stores, right before the change, the current value of the property
    (`mtcRvPre`, with its type) and, right after the change, its text form (`mtcRvPost`). The revert then
    - leaves a property alone when it no longer has the value the change set (someone fixed it by hand in the meantime –
      on 2026-12-16 the revert overwrote the admin's fixes),
    - otherwise restores the value from right before the change; the value from the inventory only when it is missing
      (a restart clears the variables) or the device refuses it.
    Every command of the revert runs on its own (`:do … on-error`): one failing step does not stop the rest.
    Lines inside blocks stay as they are."""
    pre: list[str] = []
    post: list[str] = []
    out: list[str] = []
    n = 0
    for ln, top in _top_level_lines(revert):
        if not top:
            out.append(ln)
            continue
        ps = _parse_set(ln)
        if not ps:
            out.append(f':do {{ {ln} }} on-error={{ :log warning "mtc: krok vraceni selhal" }}')
            continue
        path, sel, pairs = ps
        # a property the selector looks for goes last – after it changes the selector finds nothing
        named = set(re.findall(r"([a-z0-9-]+)[=~]", re.sub(r'"(?:[^"\\]|\\.)*"', '""', sel)))
        pairs = sorted(pairs, key=lambda kv: kv[0] in named)
        for k, old in pairs:
            n += 1
            key, get = f"r{n}", f"[{path} get {sel + ' ' if sel else ''}{k}]"
            st = f"{path} set {sel + ' ' if sel else ''}{k}="
            pre.append(f':do {{ :set ($mtcRvPre->"{key}") {get} }} on-error={{}}')
            post.append(f':do {{ :set ($mtcRvPost->"{key}") [:tostr {get}] }} on-error={{}}')
            out.append(
                f':do {{ :local a ($mtcRvPost->"{key}"); :local b ($mtcRvPre->"{key}"); '
                f':if ([:typeof $a] = "str" && [:tostr {get}] != $a) do={{ '
                f':log warning "mtc: {k} {key} zmenen rucne po zmene - ponechavam" }} else={{ '
                f':if ([:typeof $b] = "nothing" || [:typeof $b] = "nil") do={{ {st}{old} }} else={{ '
                f':do {{ {st}$b }} on-error={{ {st}{old} }} }} }} }} on-error={{ :log warning "mtc: krok vraceni selhal" }}')
    src = "\n".join(out)
    if len(src) > GUARD_MAX:
        return "", "", revert
    if n:
        # after a restart the variables are gone: an empty array = every step from the inventory, as before
        src = (":global mtcRvPre\n:global mtcRvPost\n"
               ':if ([:typeof $mtcRvPre] != "array") do={ :set mtcRvPre [:toarray ""] }\n'
               ':if ([:typeof $mtcRvPost] != "array") do={ :set mtcRvPost [:toarray ""] }\n' + src)
    head = (':global mtcRvPre [:toarray ""]\n:global mtcRvPost [:toarray ""]\n' + "\n".join(pre) + "\n") if n else ""
    tail = ("\n".join(post) + "\n") if n else ""
    return head, tail, src + "\n"


def safe_apply_body(body: str, revert: str, reverted_url: str, key: str, opts: FetchOpts, minutes: int) -> str:
    """A change with automatic revert. Before the change it stores a revert script and a scheduler on the device that adds a
    tick every minute; after `minutes` ticks (the controller did not confirm) it runs the revert, reports it to the
    controller and cleans up after itself.
    The counter is a global variable – it does not depend on when the RouterOS scheduler first runs, nor on crossing
    midnight. After a restart it counts again."""
    if not 2 <= minutes <= 30:
        raise ValueError("minutes 2–30")
    before, after, revert = guard_revert(revert)
    report = (f":local a [/tool fetch url={q(reverted_url)} http-method=post "
              f"http-header-field={q('Authorization: Bearer ' + key)} output=none "
              f"check-certificate={opts.check_certificate} as-value]")
    # right after the revert the network may still be settling: a report that fails is repeated by its own scheduler
    again = (f':do {{ {report}; /system scheduler remove [find name="{SAFE_REPORT}"] }} on-error={{ '
             f':if ([/system scheduler get [find name="{SAFE_REPORT}"] run-count] > {REPORT_TRIES}) do={{ '
             f'/system scheduler remove [find name="{SAFE_REPORT}"] }} }}')
    revert_src = (revert.rstrip() + "\n"
                  + ':log warning "mtc: zmena nepotvrzena controllerem - vracim puvodni konfiguraci"\n'
                  + f'/system scheduler remove [find name="{SAFE_REPORT}"]\n'
                  + f':do {{ {report} }} on-error={{ /system scheduler add name="{SAFE_REPORT}" interval=1m '
                    f'start-date=[/system clock get date] start-time=00:00:00 policy={SCRIPT_POLICY} comment="mtc" '
                    f"on-event={q_source(again)} }}\n"
                  + _cleanup_safe())
    tick_src = (":global mtcConfirmTicks\n"
                ':if ([:typeof $mtcConfirmTicks] != "num") do={ :set mtcConfirmTicks 0 }\n'
                ":set mtcConfirmTicks ($mtcConfirmTicks + 1)\n"
                f":if ($mtcConfirmTicks >= {minutes}) do={{\n"
                "  :set mtcConfirmTicks 0\n"
                f'  /system scheduler remove [find name="{SAFE_SCHED}"]\n'
                f'  /system script run [find name="{SAFE_REVERT}"]\n'
                "}\n")
    return (_cleanup_safe()
            + f'/system script add name="{SAFE_REVERT}" policy={SCRIPT_POLICY} comment="mtc" source={q_source(revert_src)}\n'
            + f'/system script add name="{SAFE_TICK}" policy={SCRIPT_POLICY} comment="mtc" source={q_source(tick_src)}\n'
            + ":global mtcConfirmTicks\n:set mtcConfirmTicks 0\n"
            + f'/system scheduler add name="{SAFE_SCHED}" interval=1m start-date=[/system clock get date] '
              f'start-time=00:00:00 policy={SCRIPT_POLICY} comment="mtc" on-event="/system script run {SAFE_TICK}"\n'
            + f':log warning "mtc: aplikuji zmenu, bez potvrzeni se za {minutes} min vrati"\n'
            + before + body.rstrip() + "\n" + after)


# The tick removes the timer before it runs the revert: no timer = the change was reverted (or is being reverted), so the
# device refuses the confirmation instead of deleting a revert that is halfway through.
CONFIRM_BODY = (f':if ([:len [/system scheduler find name="{SAFE_SCHED}"]] = 0) do={{ :error "mtc: zmena uz byla vracena" }}\n'
                ':global mtcConfirmTicks\n:set mtcConfirmTicks 0\n' + _cleanup_safe()
                + ':log info "mtc: zmena potvrzena controllerem"\n')


WINBOX_USER_RE = re.compile(r"^mtc-wbx-[a-z0-9]{1,12}-[0-9a-f]{4}$")


def winbox_cleanup(user: str) -> str:
    """Safeguard of the temporary user of a WinBox session through the controller (a scheduler on the device): logs it out,
    deletes it and deletes itself too – in case the controller does not end the session itself (outage, restart).
    `request-logout` is missing in some RouterOS versions, hence in `:do … on-error`."""
    if not WINBOX_USER_RE.match(user):
        raise ValueError("neplatné jméno dočasného uživatele")
    u = q(user)
    return ("{ :do { /user active request-logout [find where name=" + u + "] } on-error={}; "
            ":do { /user remove [find where name=" + u + "] } on-error={}; "
            "/system scheduler remove [find where name=" + u + "] }")
