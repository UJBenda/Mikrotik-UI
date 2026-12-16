# Test deployment – step by step

> Czech version: [cs/test-plan.md](cs/test-plan.md).

Goal of the first test: a clean Debian 13 as the controller, one MikroTik as a concentrator (optionally a second
one as a backup concentrator) and two test MikroTiks that get adopted, receive a tunnel and that the controller
reaches over REST.

I recommend starting in **lab mode** (`--lab`): certificates from the controller CA and certificate verification
disabled on the MikroTiks. No DNS or Let's Encrypt to sort out, and the whole flow gets tested. Production mode
is in section 9.

## 0. What you need

| Item | Requirement |
| --- | --- |
| Controller | Debian 13, IP in the admin network (e.g. `10.10.0.10`), internet access for apt |
| Concentrator `vpn1` | MikroTik with RouterOS v7, port 443 reachable from the test MikroTiks, IP reachable from the controller (e.g. `10.10.0.1`) |
| Test MikroTiks | RouterOS v7 (ideally current stable), connectivity to the controller (443) and the concentrator (443) |
| Names | `mtc-admin.lab`, `mtc-checkin.lab`, `vpn1.lab` – static DNS records are enough in a lab |

Address layout (example):

```
controller   10.10.0.10      (admin network 10.10.0.0/24)
vpn1         10.10.0.1       SSTP on 443, REST for the controller on 8443
tunnels      10.200.0.0/16   10.200.0.1 = concentrator, tenant "Lab" gets 10.200.1.0/24
```

## 1. Controller (Debian)

```sh
apt install -y git
git clone https://github.com/UJBenda/Mikrotik-UI /root/Mikrotik-UI
cd /root/Mikrotik-UI
./deploy/install.sh --lab \
  --admin-host mtc-admin.lab --checkin-host mtc-checkin.lab \
  --controller-ip 10.10.0.10 --admin-net 10.10.0.0/24
```

Add the concentrator in `/etc/mtcontroller/config.toml`:

```toml
[[tunnel.concentrators]]
name = "vpn1"
connect_host = "vpn1.lab"
api_url = "https://10.10.0.1:8443"
api_user = "mtc-controller"
api_password_file = "/etc/mtcontroller/vpn1.password"   # created by install.sh
api_fingerprint = "0000000000000000000000000000000000000000000000000000000000000000"  # filled in at step 2
```

Route to the tunnel pool via the concentrator (make it permanent in `/etc/network/interfaces`
or in the systemd-networkd configuration):

```sh
ip route add 10.200.0.0/16 via 10.10.0.1
```

Names for the controller itself (for the `curl` tests):

```sh
echo "127.0.0.1 mtc-admin.lab mtc-checkin.lab" >> /etc/hosts
systemctl restart mtc-web mtc-worker
curl -sk https://mtc-checkin.lab/healthz      # {"status": "ok", ...}  (thanks to /etc/hosts SNI is correct)
```

## 2. Concentrator (MikroTik vpn1)

In a lab the SSTP certificate comes from a local CA (in production Let's Encrypt, see section 9).
- RouterOS v7 will not self-sign a certificate with `key-usage=tls-server` ("failure: CA not found"), so the CA
  comes first.
- **SSTP needs an RSA key** – the server offers only RSA ciphers; with ECDSA (`prime256v1`) the client reports
  "no common ciphers". The concentrator script refuses an ECDSA certificate.
- `common-name` must be exactly `connect_host` from config.toml.

```
/certificate add name=mtc-sstp-ca common-name=mtc-sstp-ca key-size=2048 days-valid=3650 key-usage=key-cert-sign,crl-sign
/certificate sign mtc-sstp-ca
/certificate add name=mtc-sstp common-name=vpn1.lab subject-alt-name=DNS:vpn1.lab key-size=2048 days-valid=825 key-usage=digital-signature,key-encipherment,tls-server
/certificate sign mtc-sstp ca=mtc-sstp-ca
/certificate print detail where name~"mtc-sstp"   # flag K (private key), key-type=rsa
```

On the controller generate the configuration script and paste it into the concentrator's terminal
(or upload it as a file and run `/import file-name=vpn1.rsc`):

```sh
mtc-admin concentrator-script vpn1 > /root/vpn1.rsc
```

**Careful:** the script moves the concentrator's `www-ssl` (WebFig over HTTPS) to 8443 and allows it only from the
controller IP – SSTP will run on 443. WebFig over HTTP, Winbox and SSH are not changed.

The script sets up the PPP profile, the SSTP server on 443, the REST API on 8443 (only from the controller IP),
the `mtc-controller` account, the firewall (tunnels cannot see each other, only the controller may reach into
tunnels) and src-nat: management from the controller arrives at the device from the address `10.200.0.1`, so the
device needs no extra route. At the end it prints the **fingerprint of the `mtc-api` certificate** – put it into
`api_fingerprint` in config.toml and:

```sh
systemctl restart mtc-web mtc-worker
mtc-admin concentrator-check        # vpn1: OK (...), active SSTP sessions: 0
mtc-admin doctor                    # checks the whole installation – all [OK] except possible [!!] warnings
```

`doctor` checks the configuration, the master key, the DB connection, migrations, that `controller_ip` is the
server's address, the route to the pool via the concentrator, the DNS of the check-in host, fingerprints and REST
of the concentrators and the notification secret files. For an error (`[XX]`) it says what to do. In a lab,
`[!!] device certificates` is fine.

When `concentrator-check` reports "certificate fingerprint does not match", it also prints the server's actual
fingerprint. Compare it with `/certificate print detail where name=mtc-api` and only then put it into the
configuration.

## 3. Admin account and UI

```sh
mtc-admin create-superadmin you@example.com
```

On a computer in the admin network add `10.10.0.10 mtc-admin.lab` to hosts and open `https://mtc-admin.lab/`
(self-signed – confirm the exception in the browser). After logging in scan the key into an authenticator app and
enter the code.

In the UI create the tenant **Lab** (it gets the block `10.200.1.0/24`) and the site **Desk**.
(The same from the CLI: `mtc-admin create-tenant Lab`, `mtc-admin create-site Lab Desk`.)

## 4. Test MikroTik – adoption

On the test MikroTik make sure names resolve (in a lab):

```
/ip dns static add name=mtc-checkin.lab address=10.10.0.10
/ip dns static add name=vpn1.lab address=10.10.0.1
```

In the UI in the **Device adoption** card pick the site, click **Generate command** and paste the line into the
MikroTik terminal. Watch the log:

```
/log print where message~"mtc"
```

Expected result: `mtc: zarizeni zaregistrovano, ceka na schvaleni v controlleru` (device registered, waiting for
approval), `/system script` and `/system scheduler` contain `mtc-checkin`. The device shows in the UI as
**pending** (within a minute, the table refreshes by itself).

## 5. Approval and provisioning

In the UI choose the site and role and click **Approve**. At the next check-in (within 1 min) the device runs the
provisioning. Checks on the MikroTik:

```
/log print where message~"mtc"            # provisioning starts / done
/interface sstp-client print              # mtc-sstp, running
/ip address print where interface=mtc-sstp  # 10.200.1.x
/user print where name=mtc-ctl            # group mtc, address 10.200.0.1/32
/ip service print where name=www-ssl      # enabled, certificate mtc-rest; if it was disabled before,
                                          # address=10.200.0.1/32 (WebFig HTTPS does not open to the world)
/ip firewall filter print where comment~"mtc"
```

On the concentrator: `/ppp active print` shows `mtc-<serial number>`.
Within 30 s after the tunnel comes up the worker verifies REST over the tunnel and the device moves to the
**adopted** state (green in the UI, the identity is filled in).

Adopt the second test MikroTik the same way.

## 6. Security checks

| Test | How | Expectation |
| --- | --- | --- |
| Tunnels cannot see each other | from MikroTik 1: `/ping 10.200.1.2` (address of MikroTik 2) | no reply |
| Nothing from the tunnel to the concentrator | from MikroTik 1: `/ping 10.200.0.1` | no reply |
| Nothing from the tunnel to the controller | from MikroTik 1: `/ping 10.10.0.10 interface=mtc-sstp count=3` | no reply (via the normal path outside the tunnel the controller is reachable – that is how the check-in goes) |
| Controller → device only REST/ping | from the controller: `ping 10.200.1.1`, `curl -k https://10.200.1.1/rest/system/identity` | ping OK, REST returns 401 without a password |
| SSH to the device over the tunnel | from the controller `ssh admin@10.200.1.1` | refused (firewall) |
| Service account may not SSH/Winbox | group `mtc` | only api/rest-api policies |
| Admin UI outside the admin network | from another network `https://mtc-admin.lab/` | 403 (nginx) |
| Check-in host does not show the UI | `curl -k https://mtc-checkin.lab/` | 404 |
| Invalid key | `curl -k -X POST https://mtc-checkin.lab/api/checkin` | 401 |
| Used adoption token | paste the same command a second time | fetch fails (404) |
| Account lockout | 5× wrong password | further attempts refused for 15 min |
| System state | System card (superadmin only) | "worker running (round N, X s ago)", times and errors of worker steps, command queue, alerts, DB size; `mtc-admin doctor` checks the same |
| Audit | UI → Audit | registration, approval, adoption, login |
| Users | UI → Tenant users → add technician | the new account gets a temporary password (shown once), must set up MFA after login; a technician does not see user management; nobody can remove themselves |
| Password change | Password button at the top | requires the current password, other sessions are logged out |

## 7. Commands

- **Restart**: the Restart button in the UI → the device restarts within a minute, reports back by itself after
  boot and the tunnel comes up.
- **Provision again**: idempotent, the tunnel and the account are generated again.
- **Remove**: the device deletes everything the controller created (tunnel, account, `mtc:` firewall rules,
  check-in script); it disappears from the UI, the worker disables the account on the concentrator.

## 7b. New F1 features (after adoption)

Everything below is read-only, except the NTP plan, which is applied only after approval.

| Feature | Where | Expectation |
| --- | --- | --- |
| Inventory | click a device in the UI | within 5 min after adoption: overview, interfaces, neighbors, NTP; an error shows at the top |
| VLAN analysis | device detail | state "matches the model" / "no VLAN" / "old style"; for the old style a Migration preview button (preview only!) |
| Backup | detail → Back up now | a row in Backups within a minute; "Diff" shows the diff with passwords hidden |
| Drift | change the MikroTik identity by hand, Back up now | `device.config_changed` in the audit |
| Topology | Site → Topology | managed devices and neighbors (MNDP/LLDP) with ports |
| Updates | device list | within 24 h (or after a worker restart) ↑ available version shows next to the version |
| RouterOS upgrade | list → "Update → X" (or detail) | within a minute `mtc: aktualizace RouterOS…` in the MikroTik log, download + restart, the new version in the UI after boot; when the version does not change within 15 min, alert "upgrade_failed". The controller refuses versions with a critical known issue (e.g. 7.24–7.24.4) |
| Release notes | detail of a device with an available update | section "What X brings": important changes (!) and changes of components the device uses (bridge, wifi, sstp…); the controller needs outbound HTTPS to download.mikrotik.com (downloads once a day, immediately at worker start) |
| Site update | Site → Site update | preview of the order (AP/PtP → switches → gateway), Start; one device at a time, the next only after the previous returns with the new version (checked every minute); stops on error or after 30 min without return; Stop lets only the currently running one finish |
| RouterBOOT | detail → "RouterBOOT → X" (only when different) | `routerboard upgrade` + restart; after boot the same current/upgrade version |
| NTP | Site → NTP policy → Save → Generate plans | a plan for each device in Change plans; Approve refuses until you enable NTP management on the device (detail → Modules) |
| Clients | Site → Clients | DHCP/ARP/bridge host/wifi clients; for each the device + port (for wifi the AP, SSID, signal), VLAN; a port to another managed MikroTik does not count as a client location |
| Traffic graph | detail → click an interface | RX/TX over time; 6 h/24 h from 5-min samples, 7 days and longer hourly averages + dashed peaks (first points about 10 min after adoption) |
| Configuration security | detail → Configuration security; Security findings tile | findings with a suggested fix (RouterOS command): telnet/ftp/http/api, default admin, MAC server on all interfaces, SNMP public, SOCKS/proxy…; public IP without an input filter and open DNS = critical alert. The controller fixes nothing by itself |
| Port change | detail → click a port → editor; first "Enable port management" | "Apply": done within a minute (history shows "waiting for confirmation"), next check-in → "done"; on the MikroTik during the window `/system scheduler print where name=mtc-confirm`, it disappears after confirmation |
| Port profile | port editor → set PVID/VLAN/PoE → "Save as profile…"; on another port pick the profile → "Apply" | the profile fills the form, the change goes like a manual one (with revert); after the next inventory the port editor shows the profile name (the port matches it); deleting a profile does not change ports; `port_profile.create/delete` in the audit |
| Port history | unplug a cable from a port, wait for the inventory (≤ 5 min), plug it back; detail → Port history | "link down" and "link up" with time (or "link dropped N×" if it happened between inventories); a port change from the editor shows as a PVID/VLAN/PoE change; the port editor shows the history of that port |
| Firewall (zones) | gateway detail → Firewall → Zone matrix / Filter rules / NAT | zones = interface lists (WAN and LAN in the default configuration); LAN→WAN allowed, WAN→LAN blocked "except dstnat", WAN→Router blocked with icmp exceptions; clicking a cell = exceptions + the deciding rule; rule numbers match `/ip firewall filter print` (without dynamic ones), packet counts match |
| Automatic revert | on a test switch disable the uplink port (the uplink has a warning) | the device disconnects, returns by itself within ~5 min, history shows "reverted by the device" and an alert; `/log print where message~"mtc"` shows "zmena nepotvrzena" (change not confirmed) |
| PoE restart | port editor with PoE → Restart PoE | the device on the port restarts |
| Ports | detail → Interfaces | columns Link (speed, half-duplex in yellow, SFP RX power), VLAN (PVID · U untagged · T tagged), PoE (state, W); half-duplex on a link → alert |
| Infrastructure | Site → Infrastructure | tree WAN (active/backup from default routes) → gateway → switches → APs, port numbers on links, CPU/RAM, STP ROOT badge, offline link in red dashes; devices with a mini port strip on the left; optionally unmanaged neighbors |
| STP | Site → STP; detail → STP column | root bridge of the site, root port and cost for each bridge; blocked ports (alternate) = redundant path; warnings: STP off on a bridge with 2+ links to managed devices, root bridge outside managed devices, multiple roots |
| Client history | Site → Clients → "including disconnected"; Find client field above the sites | First/Last columns, "new" label (< 24 h); disconnected clients in grey (30 days); search by MAC/IP/name in all sites with the last location. Filled every 5 min, kept 90 days |
| Wi-Fi | Site → Wi-Fi | radios of all APs (including PtP), SSID, channel, client count, average/weakest signal; for a CAPsMAN controller the connected APs; warnings (radio not running, weak clients, 40 MHz in 2.4 GHz, same fixed channel) |
| Alerts | Alerts card at the top | e.g. unplug the test MikroTik's ethernet → "offline" (critical) within ~5 min; closes by itself after reconnecting; Acknowledge only marks that you know about it |
| Notifications | `mtc-admin notify-test talk` | a message in the Talk conversation (see below) |

Backup over REST (`/file/read`) has so far been verified only against a simulation. If it fails,
`journalctl -u mtc-worker` will show "backup … failed" with the reason – send it to me.

Alert thresholds (in `alerts.py`): CPU/memory ≥ 90 %, ≥ 5 link drops in 2 h (flapping), ≥ 100 port errors per
hour, backup older than 48 h, tunnel down for ≥ 3 check-ins, half-duplex on a link, DHCP pool ≥ 90 %
(`health.py`), NTP client not synchronized more than an hour after boot, update failed.

### Notifications to Nextcloud Talk

1. On Nextcloud (Talk 17.1+ / Nextcloud 27+):
   ```sh
   SECRET=$(openssl rand -hex 32); echo "$SECRET"
   sudo -u www-data php occ talk:bot:install "MikroTik" "$SECRET" "https://mtc.invalid/" "MikroTik controller alerts"
   sudo -u www-data php occ talk:bot:list            # bot ID
   sudo -u www-data php occ talk:bot:setup <ID> <conversation token>
   ```
   The conversation token is the end of the conversation URL (`…/call/<token>`). The bot URL (third parameter)
   is not used for sending – the bot only sends messages.
2. On the controller:
   ```sh
   echo "$SECRET" > /etc/mtcontroller/talk.secret
   chown root:mtcontroller /etc/mtcontroller/talk.secret; chmod 0640 /etc/mtcontroller/talk.secret
   ```
   and in config.toml uncomment the `[[notify]]` block with `kind = "nextcloud_talk"`,
   `url = "https://<cloud>/ocs/v2.php/apps/spreed/api/v1/bot/<conversation token>/message"`.
3. `systemctl restart mtc-worker`, then `mtc-admin notify-test talk`.
   Error 401 = the secret does not match or the bot is not enabled in the conversation.

E-mail: a `[[notify]]` block with `kind = "email"` (see config.toml.example), the SMTP password in the file given
by `secret_file` (0640 root:mtcontroller), `mtc-admin notify-test mail`.
Without TLS (smtps://) or STARTTLS (smtp://) the e-mail is not sent.

The worker retries unsent notifications (max. 5×); the JSON webhook works the same way
(`kind = "json"`, signature in the header `X-MTC-Signature: sha256=<HMAC of the body>`).

## 8. Backup concentrator (optional, second MikroTik)

1. A second `[[tunnel.concentrators]]` block with `name = "vpn2"` in config.toml, step 2 for vpn2.
2. New devices get an account on both concentrators; the worker catches up existing ones within 10 min.
3. Test: on vpn1 disable the SSTP server (`/interface sstp-server server set enabled=no`).
   After 5 check-ins with the tunnel down the controller sends the device a command to switch to vpn2
   (`device.concentrator_failover` in the audit).
4. **Routes on the controller**: enable `manage_routes = true` in config.toml (section `[tunnel]`)
   and run `./deploy/install.sh` again (grants the worker CAP_NET_ADMIN; changes nothing else).
   The worker then maintains `/32` routes every minute to devices via the concentrator they are connected to:
   ```sh
   ip route show proto 186        # 10.200.1.5 via 10.10.0.2 …
   mtc-admin doctor               # [OK] routes via concentrators
   ```
   Keep the static route of the whole pool via vpn1 – it is a fallback, /32 takes precedence.
   Without `manage_routes`, after switching to vpn2 REST (inventory, backups) does not work until you change the
   route manually (`ip route replace 10.200.0.0/16 via <vpn2>`); check-in and commands work anyway.

## 9. Production mode (instead of --lab)

- Public DNS for `mtc-checkin.<domain>` (and `mtc-admin.<domain>`), Let's Encrypt certificate:
  `./deploy/install.sh --certbot admin@domain.com ...` (if it fails, the controller CA runs and LE is added
  later: `mtc-admin tls letsencrypt EMAIL` or UI System → HTTPS certificate).
- In config.toml `device_check_certificate = "yes-without-crl"` (default).
- Concentrator: `/certificate enable-ssl-certificate dns-name=vpn1.<domain>` (temporarily needs port 80 from the
  internet), then `concentrator-script` again.
- MikroTiks must trust the Let's Encrypt root CA. **Verify on your RouterOS version**: newer v7 have built-in root
  certificates (`/certificate settings`), otherwise import ISRG Root X1. Without it the adoption `fetch` ends with
  a certificate error.
- Controller firewall (nftables): from the internet only 443 (and 80 for ACME), SSH and the admin UI only from the
  admin network.
- Back up `/etc/mtcontroller/master.key` and the database (`pg_dump mtcontroller`) offline.

## 9b. Verifying assumptions on a test MikroTik (for later phases)

I could not try these without a real RouterOS. Just run them and send me the output (or only "OK" /
"does not work: …"). Items 1–4 concern what is already done, items 5–6 are prerequisites for safely applying
changes (VLAN, firewall).

1. **REST over the tunnel** (fingerprint pinning, port monitor, update check) – with one command:
   ```sh
   mtc-admin device-check Lab <serial number>
   ```
   You expect `[OK]` for identity, version, ethernet monitor (port speeds) and updates.
   For `[XX] certificate fingerprint` compare
   `echo | openssl s_client -connect 10.200.1.1:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256`
   with `/certificate print detail where name=mtc-rest` on the device and send me both.
2. **Device detail in the UI** – the Link, VLAN, STP (and PoE for PoE ports) columns are filled.
3. **Update check** – the detail shows "Channel / available" and for an older version the Update button.
4. **Release notes** – the controller needs outbound HTTPS to `download.mikrotik.com`:
   `curl -sI https://download.mikrotik.com/routeros/7.20/CHANGELOG | head -1`.
5. **One-time scheduler in N minutes** (the basis of automatic change revert):
   ```
   /system scheduler add name=mtc-test start-date=[/system clock get date] start-time=[/system clock get time] interval=2m on-event=":log warning MTC-TEST; /system scheduler remove [find name=mtc-test]"
   ```
   After ~2 min one line in `/log print where message~"MTC-TEST"` and the scheduler disappears?
6. **Restoring a backup from a script** (only on a test unit – it restarts it!):
   ```
   /system backup save name=mtc-test password=Test12345
   /system script add name=mtc-restore source="/system backup load name=mtc-test.backup password=Test12345"
   /system script run mtc-restore
   ```
   Does it restart and restore without confirmation? (In the terminal `backup load` asks – the point is whether it
   asks from a script too.) After the test: `/system script remove mtc-restore`, `/file remove mtc-test.backup`.
7. **Loop protect** (loop on a port) – on a switch enable `/interface ethernet set ether5 loop-protect=on`
   and connect ether5 with another port of the same bridge using a patch cable. Then
   `/interface ethernet print detail where name=ether5` – I expect `loop-protect-status=disable`
   (port temporarily disabled). The controller turns that into a critical "loop" alert, ↻ on the port and an
   anomaly score. Send me the exact output so that the field name and value match.
8. **Actual Wi-Fi channel** (channel plan) – on an AP with the `wifi` package:
   `/interface wifi monitor [find] once` – I expect the `channel` field in the form `5180/ax/Ceee`
   (frequency / standard / position of the control channel). Send the output, mainly for a radio with channel "auto".
9. **DHCP snooping** (on test units, not in production):
   - Site → Networks and DHCP: do the trusted ports match the path to the DHCP server?
   - Enable the DHCP snooping module on the switch, create and approve the plan. Then renew the address on a client
     behind the switch (`ipconfig /renew`) – it must get one.
   - On a **router with the DHCP server on a VLAN interface of the same bridge**, after enabling snooping: do clients
     still get an address? (verifies that the bridge/CPU is trusted for snooping.)
   - Connect a second MikroTik with a DHCP server to an access port: clients get no address from it and
     `/ip dhcp-server alert print` on the router shows `unknown-server` → critical alert in the UI.
   - `/interface bridge port print` – do the ports still have the H flag (HW offload)?
10. **DHCP reservations** (Networks and DHCP → click the number of leases): enable the DHCP leases module on the
    router, for a dynamic client "Create reservation" with a different IP and a DHCP option (e.g. 42 NTP).
    Then `/ip dhcp-server lease print detail where mac-address=…` – a static lease with the new IP,
    `dhcp-option` and a comment; `/ip dhcp-server option print` – a new option with `comment=mtc`.
    After `ipconfig /release` + `/renew` the client gets the new IP. Send the output if `make-static` from the
    script reports an error.

## 9c. Managed mode – switch takeover (F5a)

Only on a test unit you may reset. Ideally a switch (CRS) or hEX carrying the uplink to the lab router; a laptop
on another port.

1. **RouterOS assumptions** (send me the answers – I may adjust the bootstrap accordingly):
   - item 6 of 9b (`backup load` from a script without confirmation) – the revert depends on it;
   - `/system reset-configuration keep-users=yes no-defaults=yes skip-backup=yes run-after-reset=x.rsc`
     with a file that contains only `:log warning MTC-BOOT` – is `MTC-BOOT` in the log after boot?
     And did the `mtc-rest` certificate (`/certificate print`) and the `mtc-ctl` user (`/user print`) stay?
2. **Site intent**: Site → Networks → Site intent. Networks: management (VLAN e.g. 99, purpose management, lab
   subnet and gateway), office (VLAN 10), guests (VLAN 20). Keep "Management untagged on trunks" ticked (the lab
   router sends the network untagged). Save.
3. **Preview**: switch detail → Control tab. Check: the uplink is the port to the router, the laptop port is
   "access – Office", the VLAN table, no red blocker. You can switch the laptop port to management so you still
   reach the switch after the takeover ("access – Management", Save exceptions).
4. **Takeover**: Create takeover plan → Change plans → Approve and apply. Within ~1 min the switch is backed up and
   reset; in the device log (Winbox over MAC) `mtc: bootstrap prevzeti zacina` and `mtc: bootstrap hotov`
   (takeover bootstrap starting / done). Within a few minutes it reports over the tunnel, the plan becomes
   **applied** and the Control tab shows "managed". Send the `/export` after the takeover.
5. **Revert**: on a second (not yet taken over) unit approve the takeover and **unplug the uplink** right after the
   reset. After ~12 min the switch restores itself from the backup (restart into the original configuration); after
   plugging the uplink back it reports and the plan will be **rolled_back** (the revert script reports it; if the
   report does not get through, the controller recognises it from the first check-in after the deadline, which
   comes from the old configuration).
6. **Reconcile**: on a managed site add a network to the intent (VLAN 30) → Reconcile managed devices. I expect
   "VLAN addition only – applied automatically" and on the switch `/interface bridge vlan print` a row 30 tagged on
   the trunks.

## 9d. Managed mode – Wi-Fi via CAPsMAN (F5b)

You need a taken-over switch (item 9c) and at least one AP with the `wifi` package (cAP ax, hAP ax², cAP ac with
wifi-qcom-ac).

1. **CAPsMAN**: Site → Networks → Intent → Wi-Fi: "CAPsMAN on" = the taken-over switch → Save Wi-Fi settings.
2. **SSID**: card "New Wi-Fi network" – e.g. "Company" in the Office network and "Guest" in the Guests network with
   client isolation.
3. **AP**: AP detail → Control → Role "AP + switch" → Save exceptions → Create takeover plan → approve.
   After the takeover: `/interface wifi cap print` on the AP (enabled, caps-man-names = the switch identity).
4. **Deploy Wi-Fi** → overview of radios and channels → plan → approve. On the switch:
   `/interface wifi capsman remote-cap print`, `/interface wifi print` (dynamic AP interfaces with the SSID),
   `/interface wifi steering print` (rrm, wnm – send the output if the command reports an error).
5. **Operation**: a client on "Company" gets an address from VLAN 10, on "Guest" from VLAN 20 and does not see other
   clients. On the AP within a minute: `/system script print where name=mtc-wifi-vlan` (comment
   `mtc-wifi:<fingerprint>`), `/interface bridge port print where comment=mtc-wifi` (each wifi interface with the
   pvid of its network).
6. **Roaming**: with two APs walk between them with a phone; on the switch
   `/log print where topics~"wireless"` – I expect "roamed"/FT. Send the output, mainly for WPA3 clients.

## 9d2. AP groups, multiple passphrases, cAP ac

You need CAPsMAN from 9d, one cAP ax and one cAP ac (wifi-qcom-ac) as "AP + switch".

1. **Group**: Wi-Fi → AP groups → + Group "Warehouse". Drag the cAP ax into the Warehouse column (or right-click
   the AP → Move to → Warehouse). `device.ap_group` in the Audit.
2. **SSID only for the group**: right-click the Warehouse column → "New Wi-Fi only for this group" –
   "Warehouse-WiFi". Deploy Wi-Fi: in the radio overview Warehouse-WiFi is only on the cAP ax. On the cAP ac
   `/interface wifi print` – Warehouse-WiFi is not there.
3. **cAP ac and VLAN**: on the cAP ac `/interface bridge port print where comment=mtc-wifi` – slave interfaces
   (wifi3/wifi4…) with the pvid of the "Guest" network. Restart the cAP ac (slave interface names may swap) –
   within 20 s after boot the ports must have the correct pvid again. Send the output before and after the restart.
4. **Multiple passphrases**: card "Company" → editor → Multiple passphrases: "Accounting" → network Guests,
   passphrase; Save, Deploy Wi-Fi. On the switch `/interface wifi security multi-passphrase print` (group mtc-mp…,
   vlan-id). A phone with the "Accounting" passphrase gets an address from the Guests VLAN, with the main
   passphrase from Office. "Company" is no longer broadcast on the cAP ac (the card shows "not broadcast on 1 AP
   without ax").
5. **FT with multiple passphrases**: walk between two ax APs with the "Accounting" passphrase – the client stays in
   the Guests VLAN.
6. **Reveal**: right-click the card → Show passphrases; `site.ssid_ppsk_reveal` in the Audit, the passphrase is
   neither in the DB nor in the plan (`config_plan.script`) (`MTCMP…` token).
7. **Deleting the group**: right-click the column → Delete group – the AP returns to "No group",
   Warehouse-WiFi is broadcast on all APs (after Deploy Wi-Fi).

## 9e. Default configuration by role and enrollment

1. Site → Deployment: for the **switch** role copy the command and paste it into the terminal of a test unit
   (wipes the configuration, users stay). After the restart: `/interface bridge print` (comment
   `mtc-default:switch`), `/system scheduler print` (mtc-enroll).
2. Within a minute the unit shows in Overview → Adoption as pending with the switch role. Approve it. After
   provisioning, detail → Control shows "managed" (without a takeover reset).
3. Netinstall: `netinstall-cli -r -s mtc-default-ap.rsc -a <IP> routeros-…npk wifi-qcom-…npk` on a cAP ax.
   After the install and after a **reset with the button** our default configuration must come up again (not the
   factory one).
4. Firewall (hEX / RB2011): role firewall – a client on ether2 gets 192.168.88.x and internet; Winbox and ping to
   the router do not work from WAN or from a network that is not in `mtc-admin`. Detail → Security and firewall →
   Zone matrix shows LAN → WAN allowed, WAN → LAN denied.
5. Switching management: in Control set a static address → Reconcile managed devices → approve the plan. The
   device reports from the new address; with a deliberately wrong gateway it reverts by itself within 5 minutes.
6. Default passwords: save the password from the label, "Show" shows it for 20 s and the Audit has a
   `factory_password.reveal` record.

## 9f. Package on a clean Debian: install, backups to the cloud, restore

Two clean VMs with Debian 13 (or Raspberry Pi OS trixie), A and B, the same IP for the controller
(B only after A is switched off), at least 2 GB RAM.

1. **A:** `sudo apt install ./mtcontroller_<version>_all.deb` → wizard `https://<IP>/` (code:
   `sudo mtc-admin setup-code`), new install, local mode, no Let's Encrypt. Save the recovery details.
2. Log in, create something recognisable (site "Restore-test", a user, a client note).
3. System → HTTPS certificate: upload your own certificate (a self-signed one with the IP in the SAN is enough) –
   it must survive the restore.
4. System → Backups:
   - schedule for 20 minutes from now, today only, keep 3 → *Save schedule*; wait – the backup is created by itself
     (`journalctl -u mtc-backup`, timer every 15 min),
   - add Nextcloud (app password) → *Verify* → *Send now*; the file is in Nextcloud,
   - add Google Drive and OneDrive according to docs/install.md (your own OAuth app), log in with the code,
     *Send now*; the files are in *MikroTik-Controller* / *Apps/<name>*,
   - 4× *Back up now* → only 3 remain in the cloud (or however many the target is set to).
5. Errors: revoke the app password in Nextcloud → *Send now* → state "error"; after the second attempt a
   notification (if you have `[[notify]]`) and `sudo mtc-admin doctor` reports the target. Fix it again (Edit → new
   password).
6. Download the latest `.mtcbak` from the cloud (not from the server), **switch A off**.
7. **B:** install the same package, choose *Restore from backup* in the wizard, upload the file, backup password.
   Verify: login with the original account (including MFA), site "Restore-test", backup targets (without logging
   in again), your own certificate in the browser, devices report (same CA, same IP).
8. On B *Back up now* → the file appears in the same cloud folders.
9. A newer backup into an older version: the restore must be refused with a version message and change nothing.

## 10. Troubleshooting

| Symptom | Where to look |
| --- | --- |
| Fetch during adoption reports a certificate error | section 9 (CA trust) or lab mode |
| Fetch reports 404 | token expired (60 min) or already used – generate a new one |
| Registration returns 400 "spravovane" (managed) | the device is already in another tenant or adopted – Remove first |
| Device stays **provisioning** | `/log print where message~"mtc"` on the MikroTik; `journalctl -u mtc-worker -f` on the controller |
| SSTP: `ssl: no common ciphers` | the SSTP certificate on the concentrator is ECDSA – issue RSA 2048 (section 2) and `/interface sstp-server server set certificate=mtc-sstp` |
| The device tunnel is `connected`, but the device stays **provisioning** and `ping 10.200.1.x` from the controller fails | on the concentrator `/ip firewall address-list print where list=mtc-controller` must contain the Debian IP (not the concentrator's); `/ip firewall filter print stats where comment~"mtc"` – the counter of `drop do tunelu` (drop into tunnel) growing = wrong address; on Debian `ip route get 10.200.1.1` must not go via the default gateway (`redirected`) – `ip route flush cache`, install.sh disables redirects |
| UI buttons "do nothing" | the confirmation is an in-page dialog (browser dialog settings do not matter); a script error shows bottom right as "UI error"; otherwise F12 → Console and `journalctl -u mtc-web -n 50` |
| The device cannot be removed ("Remove" does nothing) or adopted again ("device is already managed") | "Remove" waits for the device itself to clean up; when it does not respond, use **Forget** (removes it only from the controller, invalidates keys, the worker disables the account on the concentrator). Then a normal adoption; on the device you can manually delete beforehand `/interface sstp-client remove [find name=mtc-sstp]`, `/system scheduler remove [find name~"^mtc"]`, `/system script remove [find name~"^mtc"]`, `/ip firewall filter remove [find comment~"^mtc:"]` |
| `mtc-sstp` is not running | `/ppp active print` and `/log print where topics~"sstp"` on the concentrator; the `connect-to` name must match the certificate (outside lab mode) |
| Worker reports "certificate fingerprint does not match" for a device | compare `/certificate print detail where name=mtc-rest` with the `api_cert_fingerprint` column in the DB |
| `nginx -t` reports "Address family not supported" | the server has IPv6 disabled – delete the `listen [::]:…` lines in `/etc/nginx/sites-available/mtcontroller.conf` |
| Nothing works and you do not know why | `mtc-admin doctor` – goes through the configuration, DB, worker, network and concentrators |
| REST over the tunnel does not work | `mtc-admin device-check Lab SERIAL`; `ping 10.200.1.x` from the controller; the route to the pool; `/ip service print` (www-ssl enabled, controller address allowed) |
| The device reports (UI "last seen" changes), but commands are not executed | `/log print where message~"mtc"` – "check-in selhal" (check-in failed); `/file print where name~"mtc"`; send me the output (perhaps different behaviour of `fetch … as-value` on your version) |
| Provisioning `failed` | `/log print where topics~"script"`, manual try: `/system script run mtc-checkin` in the terminal shows the error with the line |
| The script fails on the `rest-api` policy | older RouterOS – the script automatically uses `web`; update RouterOS |

Logs: `journalctl -u mtc-web -u mtc-worker -f`, audit in the UI or
`sudo -u postgres psql mtcontroller -c "select at, action, target from audit_log order by id desc limit 30"`.

## WinBox through the controller (verify on a test MikroTik)

1. Settings → Remote access: enable, allow the port range on the controller firewall only from the office/VPN.
2. On a device ⋯ → WinBox through the controller, reason → shows address:port, user and password.
3. On the device: `/user print where name~"mtc-wbx"` (address = controller), `/system scheduler print` (safety net
   with time = now + longest duration). The date format in the scheduler matches `/system clock print`.
4. WinBox to address:port from the same public address → logs in; from another address the connection drops at once.
5. A technician (role technician) gets the read group – cannot save a change.
6. End → WinBox disconnects, the user and the scheduler disappear, shortly a new backup and the changes in the
   configuration history.
7. Without ending: after expiry / 10 min after closing WinBox the worker ends the session. Stop `mtc-worker` and let
   the safety net run: the scheduler deletes the user by itself (and `/user active request-logout` logs it out if
   the version has it).
