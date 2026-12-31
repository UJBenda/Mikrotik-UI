# MikroTik Controller – architecture design

> Czech version: [cs/architecture.md](cs/architecture.md).

State as of 2026-10-18. The living version of the document is in Claude Docs; this file is the versioned copy next to the code.

## Goal and decisions taken

We are building our own UniFi-style web controller for MikroTik: multiple companies (tenants), each with many sites, a site easily with 40 devices (routers, switches, APs, PtP links). The goal is central management, a topology map, client tracking, VLANs and traffic, statistics and error monitoring.

| Area | Decision |
| --- | --- |
| Connectivity | Exclusively outbound connections from the device to TCP 443 |
| Main channel | SSTP tunnel (real TLS), one tunnel per device |
| Backup channel | HTTPS check-in via `/tool fetch` from the scheduler |
| Concentrator | A physical MikroTik; an abstraction in the code for a later accel-ppp + RADIUS on Linux |
| Controller runtime | Natively on Debian, without Docker (systemd, PostgreSQL, nginx) |
| Language | Python (FastAPI, SQLAlchemy/Alembic) |
| Configuration changes | Desired state + automatic rollback |
| Two modes (Dec 2026) | **Monitored** devices are only read; **managed** ones are built from a clean configuration (see "Monitored and managed") |
| RouterOS | v7 only (REST API); we do not support v6 |
| Scale | Hundreds of devices, with headroom for more |
| Web UI | Administrators only, reachable from the VPN / admin network |
| CA | Own CA for client certificates, generated on the server, root kept offline |
| Retention | Months (metrics, IPFIX, audit) for tracing incidents |
| Redundancy | A second concentrator is prepared in the design from the start |

## Architecture

The controller is a set of systemd services on one Debian; the concentrator is a separate physical MikroTik in the DMZ with its own public IP and hostname. Devices in the field have no port open.

```
Devices in the field                    Concentrator (DMZ)            Controller (Debian)
┌──────────────────────┐  SSTP 443     ┌────────────────────┐  API  ┌──────────────────────┐
│ Company A · site 1   │──────────────►│ MikroTik SSTP      │◄──────│ nginx · TLS          │
│ Company A · site 2   │               │ tunnel↔tunnel drop │       │ mtc-web · UI + API   │
│ Company B · site 1   │               └────────────────────┘       │ mtc-worker           │
│ (no open port)       │──────── HTTPS check-in 443 (backup) ──────►│ mtc-collector        │
└──────────────────────┘                                            │ PostgreSQL+Timescale │
                                                                    └──────────┬───────────┘
                                                                               │ syslog, audit
                                                                        ┌──────▼──────┐
                                                                        │ Wazuh SIEM  │
                                                                        └─────────────┘
```

Devices open only outbound connections; management is always started by the controller and goes into the tunnels only via the concentrator.

| Package (.deb) | Service | Contents |
| --- | --- | --- |
| `mtc-core` | `mtc-web` | Web UI, REST API, tenants, users, adoption, DB migrations |
| `mtc-worker` | `mtc-worker` | Polling, change queue, rollback, firmware rollout |
| `mtc-collector` | `mtc-collector` | IPFIX collector, syslog reception; can be moved to another machine |
| `mtc-backup` | part of the worker | Receiving, encrypting and versioning backups, diffs |
| modules in the application | — | VLAN, CAPsMAN, PtP, topology; enabled per tenant |

Directories:

- `/opt/mtcontroller/` – application + Python venv
- `/etc/mtcontroller/` – `config.toml`, certificates, master key (root:mtcontroller, 0640)
- `/var/lib/mtcontroller/` – backups, exports, uploads from check-ins

Portability rules: configuration only from `config.toml` / env, no hard-coded hosts, data only in the listed directories. Services run as the `mtcontroller` user, not as root.

The tunnel pool (e.g. 10.200.0.0/16) is outside all customer networks. The controller has one static route to the pool via the concentrator.

## Connectivity

Each device opens two outbound connections to 443 by itself, and both must be real TLS so they get through DPI as well.

1. **SSTP tunnel** (`/interface sstp-client`) to the concentrator hostname. A valid certificate and `verify-server-certificate=yes`. Through the tunnel the controller talks to the device's REST/API-SSL/SSH.
2. **HTTPS check-in** (scheduler + `/tool fetch`) to `https://<checkin-host>/api/checkin` every 1–5 min. Sends a heartbeat and the tunnel state, downloads the command queue, uploads backups. Works even without the tunnel, so the tunnel can be repaired through it.
   The script sends its version (`sv`, `routeros.CHECKIN_REV`); the controller reinstalls an older one once
   (command `checkin_update`). When fetch fails, the script puts the controller CA back – it downloads it
   over HTTP and keeps it only with a matching fingerprint, sets `trusted=yes` (a deleted / untrusted CA
   would otherwise stop the check-in for good). For a device that no longer has the CA and whose old scripts cannot
   do that repair: `mtc-admin device-trust` prints a command for its terminal; `mtc-admin doctor` reports
   when nginx presents devices a certificate outside the controller CA.

One tunnel per device, not only per site gateway. Reason: customers have overlapping LANs (192.168.88.0/24 everywhere) and with its own tunnel IP every device has a unique management address without NAT and without touching the customer's LAN.

Pool address plan: `10.200.0.0/16` split into /24 blocks assigned to tenants (254 devices per block, a tenant can have more blocks). Blocks are only for clarity, isolation is enforced by the firewall. The pool is enough for hundreds to thousands of devices; another /16 can be added if needed.

Limitations: SSTP is TCP-over-TCP, throughput is lower. That is enough for management, polling and backups; IPFIX from big gateways can load the tunnel (see Data collection). With hundreds of tunnels a concentrator with enough CPU for TLS is needed (RB5009 / CCR2004 and up).

Redundancy: the SSTP client points to a hostname, not an IP. A second concentrator with the same PPP secret configuration (synchronized by the controller) and a script on the device that switches `connect-to` to the backup hostname on an outage.

## Security

Principle: devices do not see each other, devices see the controller only through two defined services, and the controller is the only place from which a device can be managed. Compromising one device or one tenant must not open the way further.

### Concentrator (layer 1)

- PPP profile: `interface-list=TUNNELS`, `only-one=yes`, `change-tcp-mss=yes`, no bridge, /32 point-to-point.
- Forward: allow only `src=<controller>` → pool on ports 443 (REST), 8729 (API-SSL), 22 (SSH), 8291 (Winbox); established/related; everything else from `TUNNELS` drop, including tunnel↔tunnel and tunnel→internet.
- Input from `TUNNELS`: drop (the concentrator cannot be managed from the tunnels).
- Authentication: a unique name + a long random password per device **and** a client certificate from the controller's own CA. Removing a device = disabling the secret + revoking the certificate (CRL).
- Concentrator management only from the controller's management network, not from the internet. Rate-limiting of new TLS connections on 443 against brute force and DoS.

### Device (layer 2)

- `/ip service`: www-ssl, api-ssl, ssh, winbox with `address=<controller>/32`; telnet, ftp, www, api (plaintext) turned off.
- Input firewall: management allowed only from the SSTP interface and only from the controller IP; the rest by device role.
- Users: the controller service account with a group with minimal rights; the customer's local admin account stays but is audited.
- Turn off MAC-server / MAC-Winbox and neighbor discovery on client and WAN ports; on only on infrastructure ones.
- `/ip ssh strong-crypto=yes`, turn off `/tool bandwidth-server`, `/ip proxy`, `/ip socks`, `/ip upnp` off unless needed.
- These items are a **baseline profile** that the controller checks regularly, reporting deviations.

### Controller host (layer 3)

- Debian minimal, `unattended-upgrades`, nftables default drop. From the internet only 443 for check-in via nginx; web UI and SSH only from the admin network / VPN.
- Postgres listens only on localhost / unix socket; services under their own user, systemd sandbox (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, `CapabilityBoundingSet=`).
- Web UI and the check-in API on **different hostnames** and in different nginx `server` blocks; the UI has `allow <admin network>; deny all;`.

### Application and multiple companies (layer 4)

- Hierarchy tenant → site → device. Every query filters `tenant_id` in the application and Postgres **row-level security** enforces it a second time (`SET app.tenant_id` per transaction, the application connects with a role without `BYPASSRLS`).
- Roles: superadmin (operator), tenant-admin, technician, read-only; rights can be limited to sites.
- Mandatory MFA (TOTP or WebAuthn) for all login accounts; session cookies `Secure`, `HttpOnly`, `SameSite=Strict`; CSRF protection.
- Check-in API: every device has its own token (only a hash in the DB), the request is signed with HMAC with a timestamp against replay; optionally mTLS with the same client certificate as SSTP.
- Commands from the queue may contain only predefined actions, not an arbitrary script from the web, unless the user has an explicit right.

### Secrets

- Device passwords, API tokens and `show-sensitive` backups encrypted in the DB/on disk (envelope encryption, master key outside the DB in `/etc/mtcontroller/`, later HSM/TPM or Vault).
- Regular rotation of the service account passwords on devices, driven by the controller.
- Own CA: the root CA generated on the server, then moved offline (encrypted USB / safe); only an intermediate CA stays on the server, signing the devices' client certificates.

### Audit

- Every action (who, when, on what, diff before/after) into an immutable audit log in the DB (append-only, a trigger prevents UPDATE/DELETE) and at the same time as syslog to Wazuh.
- Alerts: a new login to a device outside the controller, a configuration change outside the controller (drift), repeated SSTP authentication failures, an unknown client on the management VLAN.

## Device adoption

Adoption is one line pasted into the MikroTik terminal; the device then waits in the "pending" state until a technician approves it in the controller and assigns it to a site.

1. The technician generates a **one-time adoption token** in the controller for a tenant/site (validity e.g. 1 h, single use).
2. On the device: `/tool fetch url="https://<checkin-host>/adopt/<token>" dst-path=adopt.rsc; /import adopt.rsc`.
3. The bootstrap script sends the device identity (serial number, model, RouterOS version, MAC) and gets back only a temporary check-in key.
4. The controller shows the device as pending; the technician verifies the serial number and approves.
5. After approval the controller delivers the configuration via check-in: client certificate + key, the SSTP client (hostname, user, password, `verify-server-certificate=yes`), the API service account, `/ip service` restrictions, the input firewall for management, the check-in scheduler. On the concentrator it creates a `/ppp/secret` with a fixed IP.
6. The controller verifies that the tunnel came up and the API answers; only then it deletes the temporary key and the state is "adopted".

Security details: the token is invalidated after use; the bootstrap script is downloaded over verified HTTPS (`check-certificate=yes` with the public certificate of the check-in host); disconnecting a device (unadopt) reverts everything and revokes the certificate.

### Empty device (configuration wiped)

Both the adoption command and the role default configuration command start with `net_bootstrap_body`: when the device
has no IP and no DHCP client, it creates a `bridge` with all ethernets, a DHCP client on the bridge
(comment `mtc bootstrap`), waits for an address (60 s, otherwise `:error`) and enables NTP (a device without
an RTC starts in 1970 and verifying the controller certificate would fail). A device with an IP is not changed.
The command is pasted via Winbox (MAC) or the serial console.

### Device-mode (RouterOS 7.13+)

Since 7.17 new routers have a mode from the factory: advanced on CCR and the 1100 series, home on home routers, basic on
the others. Home forbids `/tool fetch` and the scheduler – without them neither adoption nor check-in works – and they can only be turned on
with a physical confirmation (the reset/mode button or a power cycle within 5 minutes), not remotely.

- **Adoption guard** (`routeros.device_mode_guard`): the adoption command first finds out whether it may use fetch and the scheduler.
  A value the user did not change may come empty – then the mode's default state applies (home = off). When
  it may not, the script ends with an understandable message with the command `/system/device-mode/update fetch=yes scheduler=yes`
  (it allows only what is needed, the mode stays; formerly it advised switching the whole device to advanced).
- **Inventory** reads `/system/device-mode` (section `device_mode`, slow). `hardening.device_mode` computes from it
  the mode, the flagged flag and the state of the features the controller uses (fetch, scheduler, bandwidth-test, sniffer).
- **Findings** in the security audit: `device_mode_flagged` (critical → alert `security_exposed`: RouterOS found a suspicious
  configuration at boot, turned it off and limited features – the device may have been compromised) and
  `device_mode_mgmt` (warning: device-mode forbids fetch or the scheduler, the controller cannot send changes).
- Not verified on a device in home mode – mainly whether REST returns an empty value for unchanged features, or
  the real state.

## Data collection

The worker (asyncio, a limited number of concurrent connections) polls each device separately via the REST API over the tunnel. Intervals are graded by how fast the data change.

| Interval | Data | Source in RouterOS |
| --- | --- | --- |
| 30–60 s | Interface counters, CPU/RAM, link state, wifi clients (signal, rate, bytes) | `/interface`, `/system/resource`, `/interface/wifi/registration-table` |
| 5 min | Neighbours, MAC tables, ARP, DHCP, STP, port errors, PoE, SFP | `/ip/neighbor`, `/interface/bridge/host`, `/ip/arp`, `/ip/dhcp-server/lease`, `/interface/bridge/port`, `/interface/ethernet` |
| Daily / on change | Export, binary backup, packages, RouterBOOT | `/export show-sensitive`, `/system/backup`, `/system/package`, `/system/routerboard` |

Storage: **PostgreSQL + TimescaleDB** for time series (retention of months, continuous hourly/daily aggregates, compression of older chunks), ordinary tables for state and configuration.

Traffic per client: on site gateways **traffic-flow (IPFIX)** sent through the tunnel to `mtc-collector`; aggregation by IP/MAC, VLAN and site. Because of SSTP capacity send only from gateways and with sampling where traffic is high.

Syslog: from all devices to the collector and from there to Wazuh (security events, logins, changes).

## Correlation and topology

The site topology is composed from a snapshot of all its devices in the same time window (5 min) and the result is a graph: devices, ports, links (wire / radio) and the clients hanging on them.

1. **Edges** from `/ip/neighbor` (MNDP/LLDP): "A ether5 ↔ B sfp1". Discovery on only on infrastructure ports.
2. **Uplinks**: ports with a neighbour are marked as infrastructure.
3. **Wired clients**: MACs from the bridge host tables; location = the port where the MAC is seen and which is not an uplink. A MAC only on uplinks = behind an unmanaged switch → the edge port with the most MACs, in the map as "unmanaged switch".
4. **Wifi clients**: exactly from the registration table (AP, interface, SSID, signal); VLAN from the datapath or the bridge host.
5. **Radio links**: the registration table at both ends (peer MAC, signal, CCQ, rate) → an edge of type radio with a quality metric.
6. **Client identity**: IP and hostname from DHCP leases and the gateway ARP.
7. **Traffic**: wifi bytes from the registration table; wire from the port counters if there is a single client on the port; otherwise from IPFIX by IP.
8. **STP**: the root bridge from `/interface/bridge/monitor`, port roles and states from `bridge/port`; an alert on a root change and frequent port flapping. **Tree health** (`stp.health`): the bridge monitor gives the `topology-changes` counter and `last-topology-change`; when the inventory is stored, ten-minute sums over 24 h are composed from the increment (section `stp_health`, restart = counter from zero, a gap longer than an hour = only a new baseline). A full inventory additionally reads `/interface/bridge/port/monitor` (per-port counters – which port the changes come through; a command error is not recorded). Map → STP shows the changes per hour/day and the time since the last one; from 6 changes per hour alert `stp_flapping` (from 60 critical), one per site at the gateway – every switch of the tree sees the change. SwOS switches: the template reads `dot1dStpTopChanges` and `dot1dStpTimeSinceTopologyChange` (limit 300 s).
9. **Port errors**: counter deltas (FCS, align, too-short, link-downs) per interval; an alert on growth, not on the absolute value.

The client location history is stored as intervals (MAC, port, VLAN, from–to), so "where was client X at 14:00" can be traced back.

## Safe configuration change

Every change that can cut off a device (VLAN, bridge, firewall, wifi frequency, addressing) goes through automatic rollback; without confirmation the device reverts by itself.

1. The controller creates a backup (export + `.backup`) and stores it.
2. It schedules a scheduler on the device "in N minutes (default 5) restore the backup / run the revert script".
3. It applies the change as one `.rsc` script.
4. It waits until the device reports via the tunnel or check-in and passes the check (API answers, neighbours in place).
5. Success → cancels the revert scheduler and writes the change into the audit. Failure → the device reverts by itself, the change is marked as failed.

Rules:

- The controller works with the **desired state** and computes the diff against the actual state itself.
- Changes on several devices go **from the farthest** to the nearest (by topology).
- The management VLAN and the path to the controller are protected: the controller refuses a change that would break them.
- Optionally a "dry run": show the generated script and the diff without applying.

### Implementation (commit-confirm, the counterpart of UniFi SafeOps)

A plan with `revert_script` (so far the `ports` module) is applied like this (`routeros.safe_apply_body`):

1. The device stores the script `mtc-revert` (return to the state from the inventory + reporting
   `status=reverted` + cleanup) and `mtc-confirm-tick`; the scheduler `mtc-confirm` runs it every minute.
2. The tick increments a global counter; after `confirm_minutes` (default 5) ticks it runs the revert.
   It does not depend on when the RouterOS scheduler first runs, nor on midnight; after a restart it counts again.
3. The change is made and an ack is sent → plan `confirming`, deadline `confirm_deadline`.
4. The next device check-in (the management path works) → the controller sends `confirm_plan`
   (deletes the scheduler and the scripts) → plan `applied`.
5. When the device does not report, after N minutes it reverts by itself and reports `reverted` → plan
   `rolled_back`, alert `change_rolled_back`. A plan in `confirming` after the deadline → alert `change_unconfirmed`.

**The revert from the live state** (`routeros.guard_revert`, since December 2026): for every `set` in the revert the
device stores, right before the change, the current value of the property with its type (global `mtcRvPre`) and,
right after the change, its text form (`mtcRvPost`). The revert restores the value from right before the change; the
value from the inventory only when the variable is missing (a restart) or the device refuses it. A property that no
longer has the value the change set is left alone and logged ("zmenen rucne po zmene - ponechavam"): on 2026-12-16 the
revert overwrote the admin's manual fixes made in the confirmation window. Every top-level command of the revert runs in
its own `:do … on-error` (one failing step does not stop the rest); lines inside blocks and string literals stay as
they are. `add`/`remove` are reverted as before. A revert source over 48 kB is not guarded (the device script size).

**What the audit of December 2026 closed** (`tests/test_safeapply.py`; not verified on real hardware):

- `reverted` settles the change: the command and a waiting confirmation are closed. A change with a revert is never sent
  a second time (`requeue_stale`) – without an answer for 10 minutes it is `failed`. A command that cannot be built is
  marked `failed` and does not stop the check-in.
- The device refuses a confirmation when the timer `mtc-confirm` is gone (= it has reverted or is reverting) → plan
  `rolled_back`. Refused only when sent again = the first one got through and its answer was lost → `applied`.
- A report of the revert that fails is repeated by the scheduler `mtc-reverted` every minute, a day at most. When the
  confirmation was withheld and nothing arrives for 10 minutes after the deadline although the device checks in, the plan
  is closed as reverted (`plan.revert_assumed`).
- **One change at a time** (`plans.in_flight`): while a change is sent, waits for confirmation or failed halfway and is
  still going to be reverted, the device gets nothing but the confirmation. A reconcile computed before another one took
  effect is not sent (`plans.outdated` → `superseded`), it has to be computed again.
- In a revert `set`, a property that the selector looks for is restored last. The isolation rules are restored in their
  order, including IPv6.

Safeguards: the plan expires when the port configuration has changed since it was created (`portcfg.config_basis`);
bridge VLAN rows with several IDs or a range are not edited; a change of the uplink (STP root port, a port to a
managed device) gets a warning. A technician may enter a change, only an admin may apply it (`apply`).

## Modules

### Firmware

- Channels stable / long-term per tenant or site; versions are approved by an admin.
- Staged rollout: test devices → one site → the rest; an automatic pause when a device does not report after an upgrade.
- A backup before the upgrade; after the RouterOS upgrade a RouterBOOT upgrade (`/system/routerboard/upgrade`) and a second reboot.
- Package check: `wifi-qcom` / `wifi-qcom-ac` vs. `wireless` must not be swapped by mistake.
- Maintenance windows per site.

### Backups

- Daily and before every change: `/export show-sensitive` + `.backup` with a password; the device uploads them via `/tool fetch upload=yes` to the check-in endpoint.
- Versioning, a text diff of exports, drift detection (manual changes outside the controller).
- Encryption on disk; retention e.g. 30 daily + 12 monthly.
- One-click restore from the controller (via the rollback mechanism).

### VLAN

- VLANs are defined on the site (ID, name, purpose: mgmt, employees, guests, cameras…).
- Ports have the role trunk / access / hybrid; the controller generates `/interface/bridge/vlan`, `bridge/port` (pvid, frame-types, ingress-filtering) and turns on `vlan-filtering=yes`.
- Path check: the VLAN must be allowed on all uplinks from the AP/port all the way to the gateway (from the topology).
- The management VLAN is protected and changes always go with rollback.
- **Site VLANs on a monitored switch** (`vlanprep.status`): the device detail returns `site_vlans` (which site
  networks are missing, whether vlan-filtering is on) and the UI shows a note. The plan that added them
  ("Prepare site VLANs") was removed in December 2026 – a monitored switch is only read, a managed one gets the
  networks with the reconcile.
- **Built-in profile "Trunk – all VLANs"**: in `port_profile` with `builtin=true`, PVID 1 untagged
  and `tagged='*'` = all networks of the device's site except the PVID; `*` is expanded only on use
  (`profiles.expand`), so a new site network shows up in the profile by itself. It is created for the
  tenant at the first listing of profiles and cannot be deleted (migration 0022).

### WiFi CAPsMAN

- In a site one device as the CAPsMAN manager, the other APs as CAPs; the controller manages the manager's configuration (SSID, security, datapath VLAN, channels, provisioning). Wifi thus runs even without a connection to the controller.
- Support for both generations: the new `/interface/wifi` (wifi-qcom) and the old `/caps-man` (wireless); each under a different manager.
- Monitoring: clients per AP and SSID, signal, roaming between APs, channel utilization.

### WiFi PtP

- Monitoring of both ends: signal, noise, SNR, CCQ, TX/RX rate, latency and loss over the link, history and trend.
- Alerts on a drop below a threshold or against the long-term average.
- Changes (frequency, width, protocol) always first on the far end, then on the near one, both with rollback.

## Data model

All tables except global code lists carry `tenant_id` and are under row-level security.

| Table | Key columns | Note |
| --- | --- | --- |
| `tenant` | id, name, tunnel_block | Company |
| `site` | id, tenant_id, name, address, maintenance_window | Site |
| `device` | id, tenant_id, site_id, serial, model, ros_version, role, tunnel_ip, state | state: pending / adopted / offline / removed |
| `device_secret` | device_id, kind, ciphertext, rotated_at | Passwords, tokens, certificates, encrypted |
| `interface` | id, device_id, name, type, mac, is_uplink | |
| `link` | id, site_id, a_interface_id, b_interface_id, kind, quality | kind: wired / radio |
| `vlan` | id, site_id, vid, name, purpose | |
| `port_role` | interface_id, mode, pvid, tagged_vlans | Desired VLAN state |
| `client` | id, tenant_id, mac, hostname, last_ip | |
| `client_location` | client_id, interface_id, vlan, valid_from, valid_to | Location history |
| `metric_*` | time, device_id / interface_id / client_id, values | Timescale hypertables |
| `backup` | id, device_id, taken_at, kind, path, sha256, diff_from | |
| `change` | id, device_id, user_id, script, status, rollback_at | Change queue and history |
| `audit_log` | id, time, user_id, tenant_id, action, target, before, after | Append-only |
| `user`, `role_binding` | user_id, role, scope (tenant / site) | RBAC |

## Further improvements

### Security

| Improvement | What it solves | Priority |
| --- | --- | --- |
| PAM: Winbox/SSH only via the controller | The technician does not know device passwords; sessions via the controller with recording and a time limit | High |
| Baseline profile + compliance score | Regular hardening check, reporting deviations, optionally automatic remediation | High |
| Four-eyes approval | A firmware rollout, a firewall or mgmt VLAN change on several devices needs a second person | High |
| Password and certificate rotation | Service accounts and client certificates renewed automatically, e.g. 90 days | High |
| Encrypted offsite controller backup | A backup of the DB, keys and CA outside the server; tested restore | High |
| Web UI only from the VPN / admin network | The attack surface from the internet is only the check-in API | High |
| RouterOS CVE watching | Comparing device versions with a vulnerability database | Medium |
| Rogue DHCP / rogue AP detection | An alert on an unknown DHCP server, a wifi scan against spoofed SSIDs | Medium |
| Unknown client on the mgmt VLAN / access port | An alert on a new MAC; later 802.1X via the controller's RADIUS | Medium |
| Loop and MAC flapping detection | From the bridge host history and STP topology changes | Medium |
| Penetration test and threat model | Before production deployment at customers | Medium |

### Features

- Configuration templates (profiles) per site and device role.
- Notifications: e-mail, Nextcloud Talk (bot webhook), Wazuh; duplicate suppression and escalation.
- Remote PoE restart of APs and ports directly from the map.
- Building floor plans with AP placement and a client heatmap.
- Bandwidth test between devices and from the gateway outward.
- A read-only portal for the customer (a later phase; the UI is admin-only for now).
- Inventory: serial numbers, warranties, location, purchase dates.
- A public REST API of the controller for integrations.

## Roadmap

| Phase | Contents |
| --- | --- |
| F0 Base (MVP) | Concentrator, adoption, check-in, tunnel per device; RBAC + MFA, audit log, encrypted secrets, backups |
| F1 Monitoring | Polling, TimescaleDB, dashboard; alerts (offline, port errors, STP, CPU/RAM), notifications |
| F2 Topology | Map from neighbours and MAC tables, client location, VLAN overview; IPFIX, traffic per client |
| **Gate** | Rollback verified in the lab on all device types |
| F3 Management | Desired state + rollback, VLAN configuration, drift; firmware rollout, PAM, approvals |
| F4 WiFi and compliance | CAPsMAN (both generations), PtP; baseline compliance, CVE, rogue DHCP/AP |

Phases F0–F2 only read from devices, so they cannot break anything; the outage risk comes only with F3.

### State as of 18 Oct 2026

| Phase | Done | Remaining |
| --- | --- | --- |
| F0 | everything except the own CA/client certificates; `mtc-admin doctor`, `device-check` | SSTP client certificates |
| F1 | inventory, metrics + charts, alerts (offline, tunnel, REST, CPU/RAM, ports, half-duplex, DHCP pool, NTP, backups, version, security), notifications (webhook, Talk, e-mail), worker state | TimescaleDB is not needed (hourly aggregates in PostgreSQL) |
| F2 | topology, clients with location and 90-day history, search, VLAN analysis, ports (speed/PoE/VLAN/STP), STP overview, Wi-Fi overview | IPFIX / traffic per client |
| Gate | – | verify rollback (test plan 9b, items 5–6) |
| F3 | NTP plans with approval; RouterOS/RouterBOOT updates individually and staged per site; release notes; device editing; user management | rollback, applying VLANs, firewall, desired state |
| F4 | security configuration audit (baseline) | CAPsMAN/SSID management, PtP, CVE, rogue DHCP/AP |

## F0 implementation – decisions and deviations from the design

| Topic | Design | Implementation | Reason |
| --- | --- | --- | --- |
| Web framework | FastAPI | Starlette (FastAPI sits on top of it) | The whole stack from Debian apt, without PyPI |
| DB layer | SQLAlchemy + Alembic | psycopg + hand-written SQL + own migrator (`sql/NNNN_*.up.sql`) | Fewer layers, RLS and triggers are in SQL anyway |
| Check-in authentication | HMAC signature | Bearer key (256 bits, a hash in the DB) over verified TLS | RouterOS scripting cannot do HMAC |
| SSTP client certificates | Yes | Not yet (a unique password per device + a verified server certificate) | Next step; the own CA is planned |
| Concentrator REST | – | Port 8443, only from the controller IP, certificate fingerprint pinning | 443 belongs to SSTP |
| Management into the tunnel | A route to the controller on the device | The concentrator src-nats the controller to 10.200.0.1 | The device needs no route, check-in never ends up in the tunnel, the device does not see the controller IP |
| Device verification | – | The device reports its www-ssl certificate fingerprint via the authenticated check-in, REST through the tunnel pins it | No blind trust (TOFU) |
| Service account on the device | – | `mtc-ctl`, group `mtc` (api, rest-api), login only from 10.200.0.1 | A foreign account with the same name is not overwritten |
| Commands | A queue of scripts | A queue of `kind + params`, the script is rendered only on delivery | Secrets are not in the queue, only encrypted in `device_secret` |
| Concentrator failover | A script on the device | Driven by the controller: 5 check-ins with the tunnel not running → a switch command | The logic in one place; /32 routes via the active concentrator are maintained by the worker (`tunnel.manage_routes`, module `routes.py`, only its own routes `proto 186`, a CAP_NET_ADMIN drop-in) |

## Watching new RouterOS versions

- Every device finds out the available version in its channel by itself (`check-for-updates`
  via REST, once per 24 h); the controller sees it in the inventory (`update`).
- Known version issues (`ros_versions.KNOWN_ISSUES`) are shown at the device; the controller refuses
  an update to a version with a critical issue.
- Changelogs (`releases.py`, table `ros_release`, migration 0005) are downloaded by the worker once
  a day from download.mikrotik.com for all intermediate versions of the transitions in the fleet.
  Global data: anyone may read, only the operator may write (RLS, check 15).
  The device shows important changes and changes of the components the device uses.

## DHCP snooping and foreign DHCP servers

A bridge with `dhcp-snooping=yes` drops DHCP replies (OFFER/ACK) from a port without
`trusted=yes`. The port on the path to the legitimate DHCP server must be trusted,
and that is different on every switch. So the controller computes it from the site
topology (`dhcpguard.py`):

- **DHCP sources**: DHCP servers and relays on managed devices; the relay target
  (e.g. a Windows DHCP) is found by IP among device addresses and in the client
  table (device + port); the DHCP client of a switch/AP on the bridge (its server);
  manual sources in the site policy `dhcp_snooping` (device, port, IP),
- **graph** of managed devices from MNDP/LLDP neighbours with ports at both ends,
- **trusted** = the first port on the path to the given source (only ports in the bridge),
  snooping only on bridges where DHCP flows (a trusted port or a local server/relay),
- with an unknown path or an unresolved server no plan is created for the device
  (snooping would cut DHCP off); existing trusted ports are never removed,
- on routers with a DHCP server the plan adds `/ip dhcp-server alert` (comment `mtc`);
  `unknown-server` in the inventory → critical alert `rogue_dhcp`.

Application order: trusted ports → `dhcp-snooping=yes` → alert; revert the other way round.
The plan goes through commit-confirm, but **a DHCP outage does not disconnect management** (the tunnel keeps
running), so the automatic revert does not catch a DHCP mistake – hence only with a known
path and with verification in the lab (test plan 9b, item 9). HW support for snooping is
documented for CRS3xx/CRS5xx/CCR2116/CCR2216, for others the plan warns.

## DHCP leases and static IPs

Static IP = a reservation in the MikroTik DHCP server (a static lease). The server overview
(`leases.py`, Site → Networks and DHCP → click on the lease count) combines:

- the server's leases (reservations, dynamic) with a description, DHCP options,
  address lists and blocking,
- devices with a **manually set IP** – they are in ARP in the subnet, but not in the leases,
- the vendor by MAC from the IEEE registry (Debian package `ieee-data`, `oui.py`;
  random "private" MACs are recognized by the locally administered bit),
- the location from the client correlation (switch + port, AP + SSID + signal),
- a **note** from the controller (`client_note`, per tenant and MAC – not written to the device),
- the subnet address map (up to /22), conflicts (the same IP on several MACs) and manual IPs in the pool,
- a proposal of a free address outside the pool.

Changes are a plan of the `dhcp` module (observe/manage) with a revert script and
commit-confirm: dynamic lease → `make-static` + `set`, new reservation → `add`,
removal → `remove` (the revert restores it with all values), a new DHCP option
`/ip dhcp-server option add … comment="mtc"` (values: IP `'a.b.c.d'`, text `s'…'`, hex `0x…`).
Checks: the IP in the subnet, not the gateway/network/broadcast, not used by another lease or in ARP.
The plan fingerprint counts only static leases and options (dynamic ones change all the time).

### Verification in the configuration after a change (December 2026, `planverify.py`)

The device's confirmation (ack, connection confirmation for safe changes) only says the script finished. So when created, a plan
gets `verify` – the kind and the required state (port + desired, multiple ports, lease, DHCP network, NTP, fixed security
findings). After a successful application it has `verify_status = pending`; the worker (`plan-verify`) for a plan in the state
`applied` waits SETTLE (60 s) after the application/confirmation, forces a full inventory (`inventory_full_at = NULL`) and after it
recomputes the plan from the same required state. Nothing remains → `ok`; changes remain → `failed`
with their listing (`verify_detail`), audit `plan.verify_failed` and alert `change_not_applied` (7 days); without
an inventory within 30 min → `unverified`. The device change history shows "✓ verified" / "▲ did not take effect" and, when expanded,
what did not take effect. Migration 0065. Modules without `verify` (takeover into management, Wi-Fi, tables, bond, VLAN preparation,
snooping) are not verified this way – yet; the takeover has its own reconcile.

### RouterBOOT: verification after the restart (December 2026)

The RouterBOOT step formerly ended "done" as soon as the device confirmed the command and reported after the restart – even when
`/system routerboard upgrade` did nothing (typically device-mode `routerboard=no`, the default since 7.17). Now:
on an error the `firmware` command writes the reason with the device-mode value into /log and ends `failed`; after the restart the controller
forces a full inventory (`inventory_full_at = NULL`) and compares `current-firmware` with `upgrade-firmware`. If they do not match,
or the command failed, the step gets the state **fw_failed** ("RouterBOOT did not pass") with a reason and the job continues with the next
device (RouterOS is fine). Without an inventory within 15 min (`FW_VERIFY`) the step is done with the note "unverified".
A candidate with `device_mode.routerboard = false` has a "device-mode" tag in the table with instructions for allowing it.

## Clients → Addresses (IPAM, mockup 40)

Module `addrplan.py` (the name `ipam.py` belongs to tunnel address allocation), API `GET …/sites/{s}/ipam[?cidr=]`,
`GET …/ipam` (the whole customer) and `GET …/ipam?q=` (search), records `POST …/sites/{s}/ipam/reserve`,
`POST …/sites/{s}/ipam/subnets`, `POST …/ipam/subnets` (customer plan), `DELETE …/ipam/reserve/{id}` and
`…/ipam/subnets/{id}`. Migration 0064: `ipam_subnet` (site_id NULL = customer plan) and `ipam_reserve` (a range up to 256
addresses), both with RLS. Record changes are audited (`ipam.*`); an operator may reserve, an admin manages subnets and the plan.

- **Site subnets**: internal networks from interface addresses (`dhcpguard.site_networks`; the same subnet on several devices →
  the one with the DHCP server takes precedence, then the gateway), gateway WAN blocks (addresses on WAN interfaces) and record-only subnets.
  Occupancy = known addresses in the subnet (interfaces, leases, ARP, clients within 30 days, reservations).
- **Subnet addresses** (`addresses`): origin by precedence infrastructure > reservation (static lease) > dynamic lease
  > manual (ARP or a client without a lease) > reserved in the controller. **Conflict** = several different MACs active on one IP
  (ARP, a lease in the bound state, a client seen within the last hour); returned with the name and location of each MAC. Manual IPs
  in the pool, a reservation not seen for 90 days (the lease is not bound and the controller has not seen the client), free addresses outside the pool that
  nobody had for 30 days. Map up to /22.
- **The whole customer**: subnets of all sites, overlaps between sites (without WAN), the plan (supernet) with occupancy and the first
  free /24. An overlap with another site is also shown in the site Findings.
- A DHCP reservation is not written from here: the button opens the lease editor in Settings → Networks and DHCP (a plan of the dhcp module
  with revert). The lease editor stayed there – it is a DHCP server setting; Addresses are an overview and records.
- **Full pool**: the alert `dhcp_pool_full` has a threshold and a switch at the site (`flow_watch.pool_full`, `pool_full_pct`
  50–100, default 90) in Settings → Alerts → Watch.

## Staged site update

`upgrades.py`, table `upgrade_job` (migration 0007, RLS, check 16). Steps in jsonb,
at most one running job per site (a unique index). The worker every minute: the running
step is done once the command confirmed `done` and the device reported with the target version; on
`failed` or after 30 min the job stops. The next step goes through `services.request_command`,
i.e. with the same checks as a manual update. Order by role (ap, ptp, unknown,
switch, gateway) – a restart never cuts the path to devices not updated yet.

## Modules and taking over an existing configuration (F1)

The controller must not take over or rework anything on its own. These rules apply:

1. **Adoption changes only `mtc` objects** (tunnel `mtc-sstp`, account `mtc-ctl`, group `mtc`,
   the check-in script, firewall rules with the comment `mtc:`). Nothing else.
2. **The inventory is read-only**: every 5 minutes via REST (pinning) – system, interfaces,
   bridge, ports, VLANs, addresses, neighbours, NTP, clock, packages, available update.
   Passwords are not read (users, PPP secrets, wifi keys) and keys with passwords are filtered.
3. **Backups**: daily `/export show-sensitive` via REST, stored encrypted. A configuration
   change outside the controller is written into the audit (`device.config_changed`, drift).
4. **Module mode per device**: `observe` (default – only reports deviations) or
   `manage` (may write). Only a tenant_admin may switch it and it is audited.
5. **Changes only through plans**: required state → diff against the inventory → plan (script +
   description) → approval → delivery via the command queue → confirmation. The plan is bound to
   a concrete device state (`basis_sha`); when the device changes in the meantime, the plan expires.
   For modules in `security.four_eyes_modules` (by default only firewall) a user other than the
   author must approve.

### VLAN and bridge

Target model: **one bridge with `vlan-filtering=yes`**, tagging in `/interface bridge vlan`,
access ports via `pvid`, L3 via VLAN interfaces on the bridge, `ingress-filtering`
on. The analysis (`analysis.analyze_vlan`) reports:

| Code | Severity | Meaning |
| --- | --- | --- |
| `multiple_bridges` | warning | several bridges with ports (legacy) |
| `vlan_iface_bridged` | warning | a VLAN interface as a bridge port (legacy) |
| `vlan_on_physical` | warning/info | a VLAN interface on a physical port (in a bridge = bypasses it) |
| `nested_bridge` | error | a bridge as a port of another bridge |
| `bridge_vlan_without_filtering` | warning | VLANs on a bridge without filtering |
| `bridge_not_tagged` | error | a VLAN interface on a bridge, but the bridge is not tagged in that VLAN |
| `ingress_filtering_off` | warning | risk of VLAN hopping |

Legacy setups are **not reworked automatically**. For the pattern "a bridge per VLAN + VLAN
interfaces on a trunk" the controller can generate a **migration preview** (steps + script);
more complex setups return the reasons why it cannot be done automatically. Running the migration will come
once it is verified in the lab (with rollback, from the farthest device, in a maintenance window
and with regard to HW offload – on some older chips vlan-filtering moves traffic to the CPU).

### NTP

Site policy: a primary device (synchronizes with upstream, typically `tik/tak.cesnet.cz`,
and runs as an NTP server), the other devices take time from the primary (an address in the same network)
with the first upstream as a backup, the same time zone everywhere. For clients the NTP server
does not change. NTP is the first writing module – we verify the whole plan mechanism on it.

### Port history (Time Machine)

On every complete inventory (containing `interfaces`) `porthistory.py` compares the state
of physical ports with the previous inventory and writes the changes into `port_event` (retention
90 days). A property is compared only when its source section is in both
inventories – a failure of one REST query does not produce false events. Link drops
between inventories are recognized from the `link-downs` increment.

### Firewall

Display as a UniFi zone-based firewall (`firewall.py`, read-only): zone = an own
`/interface list`, the matrix cell source → destination = chain `forward`, source → Router =
`input`. The first rule valid for the whole zone pair without further conditions decides
(port, protocol, address, time, ipsec…); conditional rules before it are exceptions,
without a rule the default accept applies. `established,related` and `invalid` are shown separately.
A zone member can be an interface or another list (expanded one level);
`!LAN` = all zones except LAN. Rules with an `in-interface` outside the zones are shown
only in the rule list.

Management plan:

1. address lists managed by the controller (e.g. management networks),
2. own chains `mtc-*` + jump rules, the rest of the firewall manual,
3. full management with templates only where the admin explicitly turns it on.

### RouterOS version

The worker has the device check the available version in its channel daily
(`/system/package/update/check-for-updates`). The table of known version issues
(`ros_versions.py`) is shown at the device. A bulk rollout of updates is F3.

## Managed site mode (F5)

State: **F5a (switch) and F5b (Wi-Fi via CAPsMAN) implemented**, waiting for lab verification (test plan 9c, 9d); F5c–F6 are a design.
Goal: the user does not deal with bridges, VLAN tables
or CAPsMAN. They define the site networks, give devices a role, and the controller computes
and deploys the whole configuration by itself. It is based on UniFi, but without the things that cannot be reliably
automated on MikroTik.

### Scope of the first version

| Topic | In the first version | Later |
| --- | --- | --- |
| Devices | RouterOS v7 with ethernet/SFP ports; Wi-Fi only the `wifi-qcom` / `wifi-qcom-ac` package (the new `/interface/wifi`) | the old `wireless` package (`/caps-man`) – such an AP will work only as a switch |
| Roles | **switch**, **AP + switch**, **CAPsMAN** (a flag on one device of the site) | **router + firewall** (VLAN interfaces, DHCP servers, zones) |
| Site gateway | a foreign / existing router; it provides the networks (VLAN, subnet, DHCP) | a managed MikroTik as the gateway from the same network definition |
| Networks on trunks | all site networks on all trunks | pruning (only the VLANs needed behind the port) |

The existing "monitoring + modules" mode stays for devices we do not want to take over
(foreign configuration, customer routers). A device is either **monitored** or **managed**;
a managed one has its whole configuration from the controller.

### Site intent (what the user enters)

1. **Networks**: name, VLAN ID, purpose (`mgmt`, `lan`, `hoste`, `iot`, `kamery`, `voip`),
   subnet and gateway (informative – for DHCP snooping, client checks and later the router).
   Exactly one network is `mgmt`.
2. **Wi-Fi networks (SSIDs)**: SSID, password (encrypted, SecretBox), network (= VLAN), bands
   (default 2.4 + 5 GHz under one SSID; `iot` only 2.4 GHz), guest client isolation
   (default for `hoste`). At most 4 SSIDs per radio (every SSID = its own beacons).
3. **Default network of access ports** (typically `lan`) and possible port exceptions
   (existing port profiles – converted from VLAN numbers to references to networks).
4. **Device role**: switch / AP + switch; CAPsMAN can be turned on on one device of the
   site. The AP role can be chosen only when the site has CAPsMAN (and the device has supported radios).

The "Load from the existing network" helper prefills the networks from the inventory (VLAN interfaces, addresses,
DHCP servers on the gateway – `dhcpguard.site_networks`), the user only confirms and names them.

### Device takeover

After adoption the device is classified by its inventory:

| Class | Distinguishing features | Takeover |
| --- | --- | --- |
| `factory` | defconf or an empty configuration | right away |
| `simple` | one bridge, no VLANs, no routing except a DHCP client | right away |
| `conforming` | one bridge with vlan-filtering matching the model | only after an explicit confirmation (clean configuration) |
| `custom` | firewall, NAT, PPPoE, several bridges, VPN, routing protocols, foreign wifi | only after an explicit confirmation with a list of what goes away |

The takeover **does not overwrite the configuration piece by piece**, but deploys it whole from scratch – the result is
deterministic and does not depend on what was on the device:

1. A `.backup` (with a password) and `export show-sensitive` into the controller and onto the device flash.
2. The controller generates `mtc-bootstrap.rsc`: the whole target configuration **including the adoption
   objects** (SSTP client, `mtc-ctl`, REST certificate, check-in, firewall `mtc:`).
3. `/system reset-configuration no-defaults=yes skip-backup=yes run-after-reset=mtc-bootstrap.rsc`.
4. The bootstrap first waits for the interfaces (like defconf: a loop with `:delay` until the ports are there),
   then sets everything up, schedules a **revert**: when no confirmation from the controller comes within N minutes (default 10),
   `/system backup load` of the original backup. At the end it deletes itself
   (it contains secrets).
5. The device reports through the tunnel → the controller verifies (REST, neighbours, ports) → confirms → done.

To verify in the lab: what the reset does with certificates and files on the flash (the REST cert is created
again in the bootstrap, the `.rsc` and `.backup` stay on the flash), the timing of `run-after-reset` on
CRS switches and the behaviour of `backup load` as a revert.

After the takeover the controller watches for drift (export vs. the generated configuration). A manual change
on the device → an alert and a plan "return to the intent" for approval, nothing automatic.

### Target switch configuration

- One `bridge` with all ethernet and SFP ports, `vlan-filtering=yes`, `protocol-mode=rstp`,
  `igmp-snooping=yes`, `dhcp-snooping=yes` (trusted only the uplink), HW offload kept
  (CRS3xx/5xx do vlan-filtering in HW; for devices without HW VLAN the controller warns
  that traffic goes through the CPU).
- **Management**: L3 only in the `mgmt` network – `vlan-mgmt` on the bridge (or the bridge itself when
  mgmt is native), a DHCP client or a static address from IPAM. No other IP.
- **Uplink**: the port towards the gateway. Before the takeover it is determined from the inventory: the port on which
  the bridge host table sees the MAC of the default gateway (with RSTP the root port). The bootstrap must keep
  exactly the way the device reaches the internet today (native / tagged mgmt),
  otherwise it will not report – the controller checks that before generating.
- **Trunks** = uplink + ports with a neighbour that is a managed MikroTik or reports
  the `bridge`/`wlan-ap` capability via LLDP/MNDP: all networks tagged, mgmt by the site
  choice native (`pvid`) or tagged, `ingress-filtering=yes`.
- **Access ports** = everything else: `pvid` of the default network, `frame-types=admit-only-untagged-and-priority-tagged`,
  edge port, loop protect.
- An unknown dumb switch (several MACs on a port, without LLDP) stays an access port – safer.

### Automatic VLAN distribution

The site topology (MNDP/LLDP, `dhcpguard.site_graph`) is a tree from the gateway. For each
managed device the port roles (above) are computed from it, and from them the bridge VLAN table:

```
for each network v:
  tagged   = trunks on which v is not native  (+ bridge, if v = mgmt and is tagged)
  untagged = access ports with pvid v + trunks with native v
```

Because in the first version all networks go onto the trunks, adding a network = a plan for all managed
devices of the site (from the farthest, with revert). A new managed neighbour on an access
port → a plan "port → trunk"; it only **adds tagged VLANs and keeps the pvid**, so it does not interrupt existing
traffic on the port. The site can allow this class of changes to be applied automatically
(the option "automatically extend trunks"); everything else goes through approval.

Checks before applying: the network VLANs must exist on the gateway uplink (from the gateway inventory,
if it is monitored; otherwise the warning "verify on the router"), the mgmt path to the controller must
not change, there must be no unmanaged hop with unknown VLAN behaviour between managed devices.

### Wi-Fi: CAPsMAN, AP + switch

Why CAPsMAN and not configuring each AP separately: according to the MikroTik documentation a client
roams with 802.11r (FT) only between APs controlled by **the same RouterOS instance**. Without CAPsMAN
FT would work only between the radios of one AP.

- **CAPsMAN host**: the most stable device is recommended (core switch / root bridge),
  not an AP. It needs an IP in `mgmt`. The new `wifi` CAPsMAN can do only local forwarding, so
  client traffic goes directly from the AP into the bridge – CAPsMAN is not in the data path.
- **On CAPsMAN** (everything with the comment `mtc`):
  - `/interface wifi security` per SSID: `authentication-types=wpa2-psk,wpa3-psk`,
    `ft=yes ft-over-ds=yes`, `ft-mobility-domain` derived from the SSID, `management-protection=allowed`;
  - `/interface wifi datapath` per network: `bridge=bridge vlan-id=<VID>`, for guests `client-isolation=yes`;
  - `/interface wifi steering`: `rrm=yes wnm=yes` (802.11k/v), a shared `neighbor-group` for the SSID;
  - `/interface wifi channel` + `configuration` **per radio** (channel and width from the plan below),
    `country=Czech Republic`;
  - `/interface wifi provisioning` per radio by `radio-mac`: master = the first SSID,
    slave = the other SSIDs for the given band;
  - `/interface wifi capsman set enabled=yes` only on `vlan-mgmt`, certificates `auto`,
    `require-peer-certificate=yes` after the first pairing (a CAP cannot be spoofed).
- **On AP + switch**: the switch configuration (above) + `/interface wifi cap set enabled=yes
  caps-man-addresses=<CAPsMAN IP in mgmt> discovery-interfaces=vlan-mgmt
  slaves-datapath=... lock-to-caps-man=yes`. The AP uplink is a trunk with all networks, the datapath
  `vlan-id` turns the radio into an access port of the given network.
- Radios on the CAPsMAN host itself are controlled by the same CAPsMAN (a CAP on `127.0.0.1` – verify in the lab).

To verify in the lab: dynamic bridge VLAN entries for wifi interfaces with `datapath.vlan-id`,
the CAP behaviour during a CAPsMAN outage (how long it keeps the SSIDs), FT with WPA3 and old clients
(the option "turn FT off" per SSID as a way out).

### Band and channel assignment algorithm

An extension of the current `channels.py` (today: all site APs hear each other, width by AP count).

**Inputs**

- Radios controlled by the site CAPsMAN, bands, current channel, number of clients and traffic.
- **RF graph**: a night scan in the maintenance window – APs one at a time, each radio briefly `/interface wifi scan`
  (interrupts only that one radio for a few seconds). From it the RSSI of every pair of our APs
  and channel utilization by foreign networks. Without a scan the conservative assumption
  "all site APs hear each other" (today's behaviour) is used.
- Policy: allowed EU channels (36–64, 100–116, 132–140; without the 120–128 weather radars),
  DFS yes/no, maximum width.

**Procedure (per site and band)**

1. **Edges**: pairs of APs with RSSI ≥ −82 dBm interfere, the weight grows with the signal
   (−82 → 1, −65 and more → 4).
2. **5 GHz width**: the widest of 80/40/20 MHz for which the number of non-overlapping channels
   ≥ (the highest number of strong neighbours of one AP + 1). The width is thus driven by density,
   not by the total AP count – 40 APs in a sprawling building can run on 80 MHz.
3. **Graph colouring (DSatur)**: APs in the order "most already coloured neighbours, then most
   clients"; each gets the channel with the lowest cost:
   `cost = Σ weight of a neighbour on an overlapping channel + foreign channel utilization
   + DFS penalty (higher for APs marked critical and for APs with a radar history)
   + change penalty (inertia – the current channel gets a discount)`.
4. **Local improvement**: repeatedly try a better channel for each AP; accept only when
   the total cost drops by more than a threshold (e.g. 15 %) – otherwise change nothing. No channel
   cycling night after night.
5. **2.4 GHz**: only 1/6/11 and 20 MHz, the same colouring. When an AP has several strong neighbours
   on all three channels, turning 2.4 GHz off on part of the APs is recommended (those whose area
   the neighbours cover) – only a recommendation.
6. **Splitting clients between bands**: one SSID for both bands, 802.11k/v steering,
   2.4 GHz transmit power ~6 dB lower than 5 GHz (the client itself prefers 5 GHz and the coverage
   of both bands is similar). Optionally "disconnect weak clients" (an access list below −80 dBm)
   against sticky clients – off by default.

**Output and deployment**: a plan with a before/after comparison (number of collisions, weighted cost), the changes go
through the radio configuration on CAPsMAN, in the maintenance window, at most a third of the APs at once (a channel change
disconnects clients for a moment). The first computation when CAPsMAN is enabled, then once a night only
when the graph changed (a new AP, a new strong foreign neighbour).

### Data model (new tables, all with `tenant_id` and RLS)

| Table | Key columns |
| --- | --- |
| `site_network` | site_id, name, vlan_id (unique in the site), purpose, subnet, gateway |
| `site_ssid` | site_id, network_id, ssid, psk (SecretBox, context SSID id), bands, isolation, ft, enabled |
| `site_intent` | site_id, mgmt_native (bool), default_access_network, capsman_device_id, auto_trunk (bool), wifi policy (DFS, max width, critical APs) |
| `device` | + `managed` (monitored / managed), extend role with `ap_switch` |
| `wifi_scan` | device_id, radio, seen_bssid, rssi, channel, scanned_at (retention a few days) |

### Phases

1. **F5a – switch**: site networks, takeover (bootstrap with revert), automatic ports
   and VLANs, drift. Lab: hEX + CRS3xx.
2. **F5b – Wi-Fi**: CAPsMAN host, AP + switch, SSIDs from networks, FT/k/v, a channel plan
   without a scan (today's assumption + width by density).
3. **F5c – RF**: night scan, RF graph, DSatur + local improvement, 2.4 GHz power.
4. **F6 – router + firewall**: VLAN interfaces, DHCP servers, zones from the same network definition.

### F5a implementation – decisions and deviations from the design

| Topic | Implementation | Reason |
| --- | --- | --- |
| Site intent | `site_policy` module `intent` (networks, `mgmt_vlan`, `mgmt_native`, `access_vlan`, `auto_trunk`), validation `intent.py` | one document, no new table; SSIDs with passwords will go into their own table (F5b) |
| Device exceptions | table `device_intent` (ports under their current names, management dhcp/static) | RLS like the other tenant data |
| Management on the device | L3 directly on the bridge, bridge `pvid` = management VLAN (an untagged member) | the same for native and tagged mgmt and for VLAN 1 too; no VLAN interface |
| Address method | when the exception says nothing, today's is kept (DHCP / static from the inventory) | the device must report after the takeover |
| Trunk | uplink + ports with a MikroTik neighbour or the LLDP capability bridge/wlan-ap; phones (telephone) not | IP phones report bridge because of the pass-through port |
| Takeover | plan `takeover`: the command makes a `.backup` with a random password (SecretBox), downloads the bootstrap from `/api/checkin/bootstrap?id=` (only for a command in the sent state) and after the ack `reset-configuration keep-users=yes no-defaults=yes run-after-reset` | a clean configuration, a deterministic result |
| Revert | the bootstrap first stores `mtc-revert` (comment `mtc-takeover`) + a tick; after 12 min without confirmation `backup load`; a configuration error = revert right away | a half-done configuration must not be confirmable |
| Confirmation | the check-in reports `tk=1` (the bootstrap is running); the controller confirms only with `tk=1` and a running tunnel; the confirmation on the device verifies the mark – after a revert from the backup it fails → `rolled_back` | a report from the old configuration must not confirm the takeover |
| REST certificate | with `tk=1` the controller accepts a new fingerprint (audited), on a revert it restores the original | the reset may delete the certificate |
| Reconcile | plan `switch` = difference of the model against the inventory (bridge ports, VLAN entries, loop protect) with commit-confirm; add-only plans approve themselves with `auto_trunk` | automatic VLAN distribution without the risk of interruption |
| Flash | takeover files go to `flash/` if the device has that directory | otherwise they would not survive a restart in RAM |

Open (after the lab): drift of managed devices (an alert on a manual change), a reconcile started by the worker
after the inventory (today by a button), input hardening on a managed switch, CAPsMAN and SSIDs (F5b).

### F5b implementation – Wi-Fi via CAPsMAN

| Topic | Implementation | Reason |
| --- | --- | --- |
| SSID | table `site_ssid` (migration 0014, RLS, checks 22): SSID, network (VLAN), bands, isolation, FT, enabled; the password only encrypted (SecretBox, context `ssid:<id>`) | secrets never in plaintext in the DB |
| Password in the script | the `capsman` plan stores only the token `MTCPSK<id>`; the password is substituted only when the command is delivered (`wificfg.fill_secrets`, tenant RLS) | the plan script is in the DB and in the UI |
| Wi-Fi policy | in the intent `wifi`: the device with CAPsMAN (only a managed device of the site), country, DFS, max. 5 GHz width | the user does not deal with channels or CAPsMAN |
| AP role | `device_intent.role` = switch / ap; AP can be chosen only when the site has CAPsMAN and the device has the wifi package (wifi-qcom, wifi-qcom-ac); the old `wireless` only as a switch | one CAPsMAN generation |
| CAP | in the bootstrap and in the reconcile: `/interface wifi cap` – discovery on the bridge (management), `caps-man-names` = the host identity, `lock-to-caps-man` | the AP does not join a foreign CAPsMAN |
| Manager | `mtc-*` objects (comment `mtc`) are replaced whole: steering (rrm, wnm), per-SSID security (WPA2/WPA3-PSK, FT + FT over DS) and datapath (bridge, vlan-id, isolation), per-radio channel + master configuration + provisioning by radio-mac, further SSIDs as slaves | a deterministic state; FT works only within one CAPsMAN |
| Channels | `channels.plan` with a policy (max. width, without DFS → narrowing until the APs fit next to each other); the channel per radio in the channel object | F5c adds the RF scan |
| No revert | the `capsman` plan has no commit-confirm | a Wi-Fi change cannot interrupt management – the APs are wired |

To verify in the lab: the names of the steering properties (`rrm`, `wnm`), dynamic bridge VLAN entries for
radios with `datapath.vlan-id` on a CAP, control of the host's own radios via `caps-man-addresses=127.0.0.1`,
`/interface wifi radio provision`, FT with WPA3 and older clients. A new AP gets into provisioning
with the next "Deploy Wi-Fi" (the radios are taken from the inventory of managed APs).

### AP groups, multiple passwords per SSID, radio VLANs by MAC

Why: on a site with dozens of APs the admin wants different sets of SSIDs on different APs, on a cAP ax one
SSID with several passwords (each password another VLAN), and the older cAP ac cannot do a VLAN in the `datapath` (802.11ac
does not support `vlan-id`) and the names of its slave interfaces change (`wifi3`/`wifi4`… by creation order).

| Topic | Implementation | Reason |
| --- | --- | --- |
| AP groups | intent `wifi.groups` `[{id, name}]` (id `g-…`), AP → group in `device_intent.ap_group` (migration 0016), SSID → `site_ssid.groups` (`[]` = all APs); a removed group returns SSIDs and APs to "all APs" | groups are part of the intent, not a RouterOS object |
| Where the SSID is broadcast | `wificfg.manager` gives a radio only the SSIDs of its group and band; >4 SSIDs per radio a warning, >8 a blocker | the beacons of every SSID take airtime |
| Multiple passwords | a `multi-passphrase` group `mtc-mp<n>`, security only `wpa2-psk` (WPA3 cannot do multi-passphrase), FT stays; passwords encrypted as one blob (context `ssid:<id>:ppsk`), names and VLANs in `ppsk_meta` (without passwords – checking the intent networks without decryption); in the script the token `MTCMP<id>X<i>`, the password is substituted only on delivery (a single pass – a substituted password is not searched again) | secrets never in plaintext in the DB or in the plan |
| ax vs. ac | an SSID with multiple passwords is not put on a radio without `wifi-qcom` (chip from `packages.chip`), with a note in the preview and on the SSID card | a client with a VLAN password would not connect on ac |
| Radio VLANs | datapath only `client-isolation` (without `bridge`/`vlan-id`); on the AP the script `mtc-wifi-vlan` (scheduler 20 s) with a table MAC → `pvid|tagged`: finds the interface by MAC, puts it into the bridge with `pvid` (comment `mtc-wifi`), tagged into the VLANs of multiple passwords, removes `mtc-wifi` ports not in the table | one mechanism for ax and ac; interface MACs are stable (`slaves-static=yes`), names are not |
| Table | from the CAPsMAN inventory (CAP interfaces: MAC + `configuration`) and the `config_map` of the last deployed `capsman` plan (`mtc-s<n>` / `mtc-r-<mac>` → SSID); the table fingerprint in the script comment `mtc-wifi:<sha>` (inventory section `scripts`, only name and comment) | the controller recognizes that an AP has a different table |
| Reconcile | worker step `wifitable`: where the fingerprint differs, a `wifitable` plan (basis = fingerprint of the installed table) approved right away; the same table is not planned again for 15 min after deployment | only radio ports in the bridge – it cannot interrupt management |
| Switch | `switchcfg.reconcile` leaves non-physical VLAN members (radios) alone | the switch reconcile must not break Wi-Fi |
| UI | SSID cards with an editor (groups, multiple passwords, CSV import, reveal with an audit), an AP group board with drag and drop, a context menu (right button / ⋯ / Menu key) on SSIDs, APs, groups, devices, plans and leases | less clicking, actions where the object is |

To verify in the lab: that CAPsMAN in the `/interface/wifi` inventory shows the CAP interfaces with `mac-address`
and `configuration`, the `multi-passphrase` syntax (RouterOS version), the behaviour of `slaves-static` after a CAP
restart, FT with multiple passwords on ax (works according to operational experience).

### Device name (identity)

The name (`/system identity`) is entered in the controller: when approving the adoption (sent right after
provisioning) or later in the overview (double click, right button) and in the detail. Only ASCII
`[A-Za-z0-9][A-Za-z0-9._-]{0,62}`, unique in the site. The command `set_identity`; in the DB the name
changes only after the device confirms (until then `identity_pending`). If the site's CAPsMAN runs on the device,
managed APs first get `caps-man-names` with both the old and the new name (command `cap_names`)
and after the rename only the new one – a CAP sticks to CAPsMAN by name, so Wi-Fi does not drop.

### Overview: click-through from tiles and reacting to problems

The overview tiles (online, offline, pending, alerts, updates, version issues, security)
expand into a list of devices with their problems and with an action to resolve right at the problem: approval with a
name, backup, Wi-Fi package replacement, update, provisioning again, alert acknowledgement.
Security findings (`GET /tenants/{id}/security`) with an exact reversible command (turning off Telnet, FTP,
HTTP WebFig, API without TLS, SOCKS/HTTP proxy, bandwidth server – `hardening.FIXES`) can be fixed
with one click: a `hardening` plan with commit-confirm (revert after 5 min without confirmation); for other findings
it offers to copy the command. The controller never turns off www-ssl/ssh/winbox.

### Clients: label, icon, logo; DHCP from the client list; clients in the infrastructure

| Topic | Implementation |
| --- | --- |
| Label, icon, note | `client_note` (migration 0017: `label`, `icon`), only in the controller; `PUT …/client-notes/{mac}` changes only the keys sent |
| Logos | `client_logo` (RLS, checks 24): a vendor logo (key = the normalized name from the OUI, applies to all its clients) or a client logo (MAC, takes precedence); only PNG/JPEG/WebP up to 64 KiB with a file header check, not SVG. The UI shrinks the image to 128 px. Served with `Content-Security-Policy: default-src 'none'; sandbox`, `nosniff` and a private cache |
| Without a logo | an icon from the menu, otherwise a badge with the vendor initials (colour by name) – we do not ship brand logos, the user uploads them |
| Static IP from Clients | `GET …/sites/{id}/clients/{mac}/dhcp` finds the DHCP server (a lease with the MAC, otherwise the client IP's subnet) and the UI opens the reservation editor with all the client's options |
| Global DHCP options | inventory section `dhcp_networks`; `leases.network_plan` changes DNS, NTP, the domain and `dhcp-option` on `/ip dhcp-server network` for all clients – a `dhcp` module plan with revert; a new option is created right away |
| Infrastructure | `GET …/infra` returns at each device the clients from the last 10 min (MAC, label, logo); the device list expands them, the tree with the "clients" option draws them as leaves (max. 10 per device, the rest "+N" into Clients) |

### Logs from devices and speed test

**Logs (syslog through the tunnel)** – the service `mtc-syslog` (`python3 -m mtcontroller.devlog`) listens on UDP
`syslog.port` (5514) on `tunnel.controller_ip`. The device does not see the controller IP: it sends to the concentrator's tunnel
address, which dst-nats the packet to the controller and the source (the device tunnel IP) stays –
the log is assigned by it; logs from addresses without logging enabled are dropped. The level per device or for the whole
site: off / errors and warnings / everything (info without debug); on the device only `/system logging action`
"mtc" and rules with it (command `syslog`). Safeguard `syslog.max_lines_per_minute` (600), cleanup after
`syslog.retention_days` (14), volume per day (`device_log_day`: lines, bytes, dropped) – the UI shows
the average per day including the tunnel overhead. Optional forwarding to a SIEM (`syslog.forward = "host:port"`).
Tables `device_log`, `device_log_day` with RLS (migration 0018, checks 25).

**Speed test** (`bwtest.py`) – RouterOS bandwidth-test between two online devices via REST in the tunnel:
on the target a temporary user `mtc-btest` (a random password only in memory, allowed only from the source address by
`/ip route check`) and the bandwidth-server enabled only for the duration of the test; after the test (even after an error) the user is gone and the server
in its original state. The result (per-second course, average/max, CPU of both sides, losses) in `bw_test`;
the target only to an address the target has according to the inventory. The UI shows a data usage estimate beforehand.

### Wi-Fi client diagnostics: roaming and timeline

When a client complains, the **timeline** decides: which AP/radio it was at, with what signal, when and how
it moved elsewhere, and when and why it disconnected. In addition the controller itself derives **findings with advice** from the timeline (`wifidiag.diagnose`):
bouncing between two APs (ping-pong), a "sticky" client on a weak AP, repeated disconnects with the most frequent
reason, transitions without FT (a full login = an outage), login errors (an old password), weak signal, low rate.

| Source | What it gives | Precision |
| --- | --- | --- |
| events from logs (`wireless`, the "Wi-Fi events" option at the device / site, migration 0019 `wifi_event`) | connect, disconnect with a reason, roaming (FT), login errors | to the second |
| registration table samples at inventory (`wifi_sample`, 7 days) | AP/radio, SSID, signal, rate | inventory (5 min); an AP change = a "derived" transition |

CAP interfaces on CAPsMAN (`cap-wifiN`) are translated to the AP and radio by MAC (`iface_map`), so it does not matter whether
events are sent by CAPsMAN or by the AP itself. UI: Site → Wi-Fi → "Client roaming and problems" (clients by
severity, a matrix of transitions between APs), a click on a client (or Clients → right button → Wi-Fi timeline)
opens swim lanes per AP coloured by signal, marks of transitions and disconnects and the signal course with a −75 dBm line.

## Fast delivery of changes

The device picks up commands via check-in (the scheduler once a minute); a change with revert
needs one more check-in for confirmation. So that a change does not take minutes:

- **Kick**: after a plan is approved, after a manual command and after an ack (the next command or the confirmation)
  the controller calls `/execute` with the check-in code via REST in the tunnel – the device picks up the command
  right away (`services.kick`, in the background, best-effort; when the tunnel is down, the scheduler delivers).
  Its own files `mtc-kick[a-d].rsc` in turn, so close check-ins do not delete each other's command file.
  Provisioning is not kicked (it changes the password of its own account mtc-ctl – only the scheduler may do that),
  a takeover is confirmed only after the reset.
- **Fast inventory**: after an ack the device is marked for a new inventory and the worker loads it right away between rounds
  (every 5 s).
- **UI**: `GET …/devices/{id}/activity` – the device detail shows the progress (waiting for delivery →
  the device is executing → waiting for confirmation → done) and refreshes itself after completion and a new inventory.

## Default configuration by role and reporting (like UniFi)

A new unit is prepared before mounting: Site → Deployment → the default configuration of the chosen role
(switch, AP, switch + AP, switch + CAPsMAN, firewall). Two ways:

- **Netinstall** `-s mtc-default-ROLE.rsc` – an own default configuration, applies even after a reset by the button;
- **a running unit**: a one-liner downloads the script from `/enroll/<key>/default/<role>` and runs
  `reset-configuration no-defaults=yes keep-users=yes run-after-reset=` (files into `flash/` if the device has it).

| Topic | Implementation |
| --- | --- |
| Default state | one `bridge` with all ports, `vlan-filtering=yes`, everything in VLAN 1 untagged, a DHCP client on the bridge, NTP, telnet/ftp/www/api off, MAC server off; AP: radios off (SSIDs only from CAPsMAN) |
| Firewall | WAN ether1 (DHCP client), LAN bridge 192.168.88.1/24 + DHCP server, zone firewall `fwmatrix`: zones = interface lists, the `mtc-admin` address list for management, policy LAN → WAN, allowed inside a zone, otherwise a default deny; input only services (DNS/DHCP/NTP) from internal zones and management from `mtc-admin`; NAT, IPv6 without access from WAN. Comments `mtc-fw:` (not `mtc:` – those are tunnel rules) |
| Reporting | the scheduler `mtc-enroll` every minute `GET /enroll/<site key>?role=…` → adoption step 1 with the role → the device waits for approval (manual); after the check-in is installed the scheduler removes itself |
| Site key | `site_policy` module `enroll`: a hash (lookup) + an encrypted form (display in the UI); multi-use, rotation invalidates old scripts; tenant_admin only |
| After adoption | the mark `mtc-default:<role>` in the bridge comment → the device is managed right away (`managed_at`), without a takeover by reset; the role from the default configuration (`device_intent.role`) |
| Reconcile | additionally the bridge `pvid` (management VLAN) and the management address DHCP ↔ static (the new address before the old one disappears; with automatic revert) |
| Default passwords | table `factory_password` (migration 0015, RLS, checks 23) by serial number, encrypted, CSV import, display only for tenant_admin and audited |

Firewall/router is only a default configuration so far; reconciling networks and the zone matrix editor will come with router management (F6).
To verify in the lab: `netinstall-cli -s` (an own default configuration survives a reset by the button),
`run-after-reset` with a script from `flash/` on older units, FastTrack with `hw-offload` on RB2011/hAP ac².

## Wi-Fi packages and staged update from the edge of the network

- `packages.py` watches the Wi-Fi driver by board and architecture: 802.11ax → `wifi-qcom`, 802.11ac Wave2
  on ARM → `wifi-qcom-ac`, mips/older → only `wireless` (in managed mode only as a switch). Alert
  `wifi_package` (an AP or a board with an obvious remedy) and `package_version` (an extra package with a version other than
  routeros – RouterOS disables it). The command `wifi_package` downloads the right `.npk` for the device's version and architecture
  from download.mikrotik.com, schedules uninstalling the wrong one and restarts after the ack. The AP role has
  a blocker with a concrete remedy until the driver matches.
- The staged update orders **from the edge of the network**: distance from the gateway in the neighbour graph (MNDP/LLDP),
  the farthest first, the gateway last; without topology by role. Manually: selection and order from the UI
  (`order` in the POST), the server verifies these are only candidates with an available update.
  `/system package update install` also updates extra packages (wifi-qcom…) to the same version.

## Deployment modes: remote management and a local controller

| | Remote management (`tunnel.provider = "mikrotik"`) | Local (`tunnel.provider = "none"`) |
| --- | --- | --- |
| Where it runs | a central server, devices at customers | in the network it manages (Debian, Raspberry Pi, VM) |
| Management path | SSTP tunnel to the concentrator, the controller src-natted to `10.200.0.1` | directly the device LAN address |
| `device.tunnel_ip` | an address from the tunnel pool (IPAM) | the address the device reports from (check-in); changes with DHCP |
| Firewall on the device | from `mtc-sstp` only management from the concentrator, the rest from the tunnel drop | `chain=input src-address=<controller_ip>` accept (REST, ping), nothing is dropped |
| `www-ssl`, account `mtc-ctl` | only from `10.200.0.1/32` | only from `controller_ip/32` |
| Syslog | target `10.200.0.1`, the concentrator dst-nats | target `controller_ip` |
| Failover, routes, alarm `tunnel_down` | yes | no (there are no concentrators) |

Local mode (implemented):
- `config.TunnelConfig.local`; in local mode there must be no concentrators and no `manage_routes`,
  `build_providers` returns `[]`, the worker skips the tunnel and route steps by itself (no providers).
- Management address = the check-in source (`services.set_local_address`, audit `device.address`). An address
  already held by another device (NAT, DHCP race) is not taken over. Approval waits for the first check-in.
- Provisioning (`routeros.provision_body` with `local=True`) removes a possible old `mtc-sstp`
  (transition from remote management), the rest (REST certificate, account, check-in) is the same as with a tunnel.
- A takeover by reset is confirmed by the bootstrap reporting (`tk`) without the condition of a running tunnel.
- UI: `/api/admin/me` returns `mode`; in local mode "Management IP" instead of "Tunnel".

### Single-package installation and wizard (implemented, `firstrun.py`, `packaging/`)

The package `mtcontroller_<version>_all.deb` (dependencies only from Debian 13: python3-starlette, -uvicorn,
-psycopg, -pydantic, -cryptography, postgresql, nginx). `postinst` creates the user, the database and the roles,
runs the migrations, generates the master key and a temporary certificate and starts only the **wizard** (`mtc-setup`,
user `mtcontroller`, access by a one-time code from `/etc/mtcontroller/setup-code`, attempt limiting).
Wizard: mode choice (local / central), controller address, hostnames, management networks, certificate,
the first superadmin (MFA at login), company and site. Privileged steps are done by root
`mtc-setup-apply` (started by a `.path` unit over `setup/request.json`): it verifies the request again
(`SetupPlan`), writes `config.toml`, certificates, nginx and switches the services; the wizard turns off.

Own CA (`security.device_ca_file`): RSA 2048, the key root-only in `/etc/ssl/mtc`, a public copy for
nginx in `/etc/ssl/mtc-public`. The scripts for devices (`routeros.trust_ca_body`) – the adoption one-liner,
the default configuration reporting, the takeover bootstrap – download the CA over HTTP, and if the SHA-256 fingerprint
does not match the value in the script, they delete everything newly imported. TLS verification on the device thus stays
on (`yes-without-crl`) even without a public CA.

### Connecting a local controller to a central one (uplink, design)

Goal: a local controller (edge) manages its devices by itself and has **one outbound HTTPS
connection** to the central one – no tunnels to individual devices, no open ports at the customer.

1. **Pairing**: the central one issues a one-time pairing code for a company/site. The edge
   generates an Ed25519 key (`cryptography`), sends the public key with the code; the central one stores
   `edge_controller` (a tenant table with RLS) and returns its public key. From then on all messages are
   signed (timestamp + nonce against replay), TLS with verification of the central certificate.
2. **Transport**: the worker on the edge holds a long-poll `POST /api/uplink/sync` (≈25 s): upward it sends
   changes (device overview, alarms, health, clients – summaries, not raw data), downward it receives
   a queue of requests. Works through NAT/proxy, from the customer's network only 443 outward.
3. **Remote management = an API relay**: when a technician in the central one opens an edge site, the UI calls the same
   `/api/admin/...` endpoints; the central one does not process them itself, but queues them as a request for the edge.
   The edge carries them out against its own API as a service principal limited to the paired company and
   a whitelist of paths (without user, system and uplink management) and returns the response. The whole UI thus works
   remotely without replicating all tables; the overview and alarms from item 2 are visible in the central one even during
   an edge outage.
4. **Security and audit**: the edge can disconnect the cloud at any time (it invalidates the key); every action via the relay
   is recorded on both sides (`audit_log` with `via: uplink` and the user from the central one); device secrets
   never leave the edge.

## Controller backups and restore

`sysbackup.py`, run by root (`mtc-admin backup`): by the plan from the administration (`mtc-backup.timer`
runs every 15 minutes, `backupplan.py` decides whether it is time), on request from the UI
(System → Backups writes `/var/lib/mtcontroller/backup-request`, `mtc-backup.path` starts the service).

| What | How |
| --- | --- |
| Contents | `pg_dump -Fc` of the whole DB (as `postgres` – RLS is FORCE even for the schema owner), `config.toml`, `master.key`, concentrator passwords, the CA for devices (`ssl/ca.key`, so devices trust it even after a restore), nginx certificates and their kind (`active.json` – an own/purchased certificate survives a restore), the wizard plan, `manifest.json` (format, application version, schema version) |
| Encryption | backup password → scrypt (2^15, 8, 1) → AES-256-GCM in 1 MiB blocks; the block number and the last-block flag in the AAD (truncation and swapping are detected) |
| Password | generated by the wizard, `/etc/mtcontroller/backup.key` (0600 root), shown in the recovery data and by `mtc-admin recovery-kit` |
| Plan | `system_setting` `backup`: on, time (server local time), days of the week, how many to keep; a missed deadline is caught up the same day, after an error a new attempt at the earliest after an hour |
| Storage | `/var/backups/mtcontroller` (0750 root:mtcontroller, files 0640 – the UI offers them for download, they are encrypted), `keep` from the plan are kept |
| Off the server | `cloudbackup.py`, table `backup_target` (operator only, RLS): Nextcloud (WebDAV, app password, chunked upload v2 above 10 MiB), Google Drive (OAuth device code, scope `drive.file`, resumable upload), OneDrive (device code, `Files.ReadWrite.AppFolder`, upload session). Several targets, each with its own `keep` (deletes only its own `mtc-*.mtcbak`). Secrets in SecretBox (context `backup_target:<id>`), the Microsoft refresh token rotates and is stored after every refresh. Uploaded by the worker (user mtcontroller, reads the files via the group) in a thread; after an error a backoff of 15 min → 6 h, "Send now" in the UI |
| Check | `doctor`: the password exists, the last backup, off-server targets; worker `sysalerts.py`: a backup older than the plan + 6 h, a backup error, a target not logged in or failed 2×, the plan turned off → notifications to the `[[notify]]` targets without tenant restriction (once on opening, once on resolution) |
| Audit | `system.backup`, `system.backup_failed`, `system.backup_request`, `system.backup_download`, `system.backup_plan`, `system.backup_target_*`, `system.backup_upload(_failed)`, `system.restore` |

Restore (the wizard "Restore from a backup" or `mtc-admin restore FILE`): decrypt, verify
the manifest and the tar contents (only expected paths), **check the version**, recreate an empty DB,
`pg_restore` as `postgres`, put the files back and run the migrations.

Versions: the manifest carries the number of the last schema. An older backup → the migrations run after `pg_restore`
(tested: a backup without the last migration is restored and migrated). A backup from a newer version than the
installed application knows is refused before the DB is touched – first install at least the same
version. The configuration is backward compatible (new options have defaults). After a restore on another
server the wizard warns when the server IP differs from `controller_ip` in the backup (devices report
to the original address).

One controller = one folder in the cloud: retention deletes the oldest `mtc-*.mtcbak` in the folder, two
controllers in the same folder would delete each other's backups. After a restore on a new server the targets
are restored from the DB and the new server continues into the same folder – the old server must be turned off.

A Google OAuth app in the "Testing" state has a refresh token for only 7 days – it must be switched to
production (the `drive.file` scope does not require Google verification).

### First-run wizard – steps

Code → new installation / restore → mode → network and certificate → region (country for Wi-Fi, time zone,
NTP → `[site_defaults]`, `regional.py`; the time zone also for the server) → administrator, company and site →
summary → progress → **recovery data** (backup password, DB without passwords – peer over the unix socket, paths;
download / print, confirm it is saved) → switchover to the controller. A restore skips the mode, region and
administrator (everything is in the backup).

## Port tools, bulk edits, LACP/MLAG, Wi-Fi power and spoofed APs

Based on a comparison with UniFi, Meraki, Aruba and Omada (the document "Switch and AP management – what to adopt"):

- **Live tools** (`porttools.run_tool`, REST in the tunnel, audit `device.tool.*`): ping and traceroute from the
  device, Wake-on-LAN (interface = the bridge where the MAC is seen), cable test (`cable-test` with `duration`,
  `once` on older ones), port LED blinking. Port restart (`port_bounce`) and PoE (`poe_cycle`) go through the command
  queue – the script runs to completion on the device even on the uplink.
- **PoE watchdog**: RouterOS can do it natively (`/interface ethernet poe power-cycle-ping-enabled/address/timeout`,
  an IP or MAC address – MAC-ping only from the given port). The controller proposes a target: the IP of the MNDP/LLDP neighbour, the IP of the client
  on the port, the MAC of a MikroTik. Default 60 s (the RouterOS 5 s is short for an AP restart).
- **Port profiles** like UniFi (PoE, native, tagged, edge, watchdog), profile editing, **bulk application**
  (`porttools.bulk`): one plan with revert per switch; `portcfg.plan_many` composes VLAN membership across ports.
- **LACP**: bonds are part of the device intent of a managed switch (see "Save = deploy"). The plan generators for
  monitored switches (LACP and the MLAG pair in `bondcfg`) were removed in December 2026; `bondcfg` only lists the
  bonds of a device for the UI.
- **Port lock**: `learn=no`, a static bridge host and the chip ACL (Marvell Prestera – CRS3xx/5xx; allow the MAC,
  drop the rest), elsewhere the bridge filter (only traffic through the CPU – a warning). Comment `mtc-lock <port>`.
- **Wi-Fi**: `txpower.py` (balanced power), an 802.11k/v switch, a scan of the surroundings (`rogue.py`, table `wifi_bss`
  with RLS, migration 0020): own / rogue (a foreign BSSID with our SSID → alert `rogue_ap`) / neighbor; a night scan
  2–5 am by the policy `rogue_scan: night`.

To verify in the lab: `cable-test` and `blink` via REST, the lock ACL rules on CRS3xx, MLAG on two CRS
(7.22+ and 7.16), the output of `/interface/wifi/scan` via REST (fields `address`, `channel`, `signal`).

## HTTPS certificates (tlscfg)

The installation must not depend on Let's Encrypt. nginx points to the fixed slots `/etc/ssl/mtc/admin.{crt,key}`
and `checkin.{crt,key}` (local mode only `admin`); the slot contents change without editing the nginx configuration.

- **Start:** the wizard, `install.sh` and package updates (`mtc-admin tls bootstrap`) first fill
  empty slots with a certificate from the controller CA (names + controller IP) – nginx always starts.
  An older installation with the LE `mtcontroller` is taken over. `device_ca_file` is always in the configuration: devices get the controller
  CA at adoption and the check-in repair works with it without touching the device.
- **Let's Encrypt:** `certbot certonly --webroot` (port 80 is always served by nginx, the wizard too),
  lineage `mtc-<slot>`. A failure = a warning, the previous certificate stays. Renewals are carried into the slot by the
  deploy hook (`renewal-hooks/deploy/mtcontroller` → `mtc-admin tls-sync`).
- **Own PEM:** a check that the key belongs to the certificate and is valid; another name only a warning.
- **Revert:** after every change `nginx -t`; on an error the previous slot files are restored.
- **Permissions:** the web (superadmin) only validates the input and writes `tls-request.json` (0600); root carries it out via
  `mtc-tls.path` → `mtc-admin tls-apply`, the state into `tls-status.json`, audit `system.tls*`
  (without the key). Public copies of the certificates and `active.json` (slot kind) are in `/etc/ssl/mtc-public`.
- **Devices:** verify the check-in; a public CA only with RouterOS 7.19+ and the built-in CAs for fetch (`/certificate/settings builtin-trust-store`).
  So the UI warns at the check-in and recommends LE only for the administration.
- `mtc-admin doctor` reports a missing slot, an uncovered name and expiry < 14 days.

## A UniFi-like interface (simplification stage 1)

Navigation is bound to the site (the selection at the top of the left panel) and has five sections:

| Section | Contents |
|---|---|
| Overview and topology | site state tiles (click-through with a fix), infrastructure map, topology, STP |
| Devices | the site device table (pending ones without a site in all); "Ports of all switches" |
| Clients | wired and Wi-Fi clients; the client panel |
| Site settings | Networks (VLAN, DHCP, leases, DHCP snooping) · Wi-Fi (SSIDs, AP groups, advanced radio settings collapsed, roaming, radios) · Port profiles · System and deployment (adoption, NTP, staged update, default configuration) |
| Activity and audit | alerts, changes (plans – journal and approval), audit |

Below the line: All sites (list, searching a client in the tenant), Users, System (superadmin).

- **No detail subpage**: a click on a device (table, map, topology) opens a panel on the right with
  the tabs Overview (ports, connection, actions, summary, a collapsed Device management with advanced modules and
  Backups and history), Ports (port manager, traffic, Time Machine), Wi-Fi (APs only: radios, SSIDs,
  group) and Diagnostics and logs (security and firewall, VLANs and interfaces, tools and the speed
  test, logs). Esc closes the panel.
- **The client panel** replaced dialogs: label, icon, logo, **a fixed IP in one click** (a reservation of the
  current address on the DHCP server serving the client – a dhcp plan with automatic revert;
  without the admin right it is stored for approval) and the Wi-Fi timeline as a tab.
- The browser remembers subtabs (`prefs.sub`); after a site change the open section is reloaded.
- Stage 2 (backend) will bring automatic deployment of intent changes and the adoption chain; then the
  buttons "Prepare site VLANs", "Reconcile managed devices" and the observe/manage modules will disappear from the panel.

## Monitored and managed (December 2026)

After the core-switch incident (2026-12-16) the project keeps two clear modes instead of a mix. Taking over a running
configuration and merging into it is the hardest variant and never complete (MikroTik can set anything, the controller
cannot understand everything) – it is exactly what cut the core switches off.

| | Monitored (existing networks) | Managed (the UniFi way) |
| --- | --- | --- |
| Configuration | belongs to the admin (WinBox); the controller only reads it | built by the controller from the intent |
| How a device gets here | adoption (provisioning the management access) | a clean configuration: a prepared device ("Prepare device") or a takeover (backup, reset, bootstrap) |
| Configuration plans | none – `plans.MONITORED` at creation and at approval | reconcile, ports, LACP, gateway, VPN, Wi-Fi… with commit-confirm |
| Manual change on the device | it is simply the configuration (backups and the change log record it) | drift: reported, the plan with it stays a draft; "take over" only for ports/bonds, otherwise the reconcile returns it |
| What the controller still does | monitoring, map, timeline, backups (and restore scripts), change log, alerts, NetFlow/syslog export, firmware updates, reboot, PoE/port restart, LED, cable test, WinBox through the controller | everything |

- What stays possible on a monitored device are operations, not configuration: management access (tunnel, API user,
  certificate, check-in), monitoring exports (syslog, NetFlow), identity, firmware, reboot, PoE/port restart,
  live tools. Everything else is refused with "sledované zařízení controller nemění – …".
- Instead of a plan a monitored device gets the commands to paste into WinBox where the controller has them ready:
  security findings (`POST …/hardening-fix` with `preview`), the multi-link scenario of the gateway (the preview).
- The observe/manage module switches are gone, with their endpoint (`POST …/devices/{id}/modules`); `device_module` stays only as history (a managed device is `manage` for
  all manageable modules, a monitored one is never changed).
- The site NTP and DHCP snooping plans skip monitored devices with the reason; "Prepare site VLANs" and LACP on a
  monitored switch are gone; MLAG (dropped in November) was removed from the API.
- A takeover never merges: the adoption chain stops even a conforming configuration (`needs_confirm`), the takeover
  plan needs `confirm_ports` when ports carry something else today, and a bond made by hand is a blocker until it is
  taken into the intent. What the device has can be taken into the intent only by an explicit choice (ports and bonds
  "as they are").
- Open: the multi-link scenario on a managed gateway is still a separate plan next to the gateway intent (gwcfg);
  it belongs into the gateway intent.

## Save = deploy (stage 2a)

`autoapply.py`: after saving site networks, SSIDs, AP groups, device exceptions or a port of a managed
switch, the difference is computed for **managed** devices (`switchcfg.reconcile`, CAPsMAN), the plan is approved
right away under the user's name and the device is woken up (kick). Commit-confirm with a revert within 5 minutes
still applies, the plans stay as a journal (Activity → Changes). The API response carries `apply`
(`applying` / `draft` / `blocked` / `ok` per device); the UI shows a non-blocking indicator
"Applying changes… → Done" by `GET /tenants/{tid}/plans/status?ids=`.

- A plan stays for approval for a user without the right to approve (a technician) and for modules in
  `security.four_eyes_modules` (by default only `firewall`; whoever adds `switch`/`capsman` has four eyes on networks too).
- **Drift holds the plan**: before the change is saved, `autoapply.drift` (`takeover.reconcile_changes`) computes
  what a reconcile would change right now. A device that already differed from the intent (a manual edit on the device,
  a model of a newer controller version, an earlier plan left as a draft) gets the plan as `draft` with the differences
  in `drift` – the plan would deploy them too, and the safeguard only checks that the controller reaches the device, not that
  the users' traffic still flows (a real case: adding an unused VLAN also reverted manual port edits on the core
  switches and cut the admin off while the controller stayed connected). A device with our own plan in flight or applied
  after its last inventory is not counted (the inventory does not show the change yet). Every endpoint that deploys
  right after saving takes the snapshot before saving (intent, device exceptions, ports, LACP, gateway, VPN, links,
  IPsec, DNS records, zone matrix, internet access).
- CAPsMAN is planned only when the script changes against the last deployed one.
- **Ports of a managed switch**: the VLAN part (PVID, tagged, disabled) is stored as an exception of the device
  intent and reconciled; PoE, description, edge and watchdog go via a port plan. All site networks tagged
  = `trunk`, none tagged = `access`, otherwise the new mode `hybrid` (native VLAN + selected tagged ones).
  A change the model refuses (the uplink as access) is not stored.
- **Ports as they are** (`switchcfg.ports_as_is`): a port without a neighbour, an exception or a bond would get the site
  default (access) – a server with VLANs (Hyper-V SET, ESXi, Proxmox) announces nothing over LLDP/MNDP, so this is
  exactly what cut the VMs off on 2026-12-16. On a bridge with VLAN filtering already on, such a port's current state is
  derived (disabled → `off`, untagged only → `access`, untagged + tagged → `hybrid`, tagged only → `hybrid` with
  `"native": false` = exactly those VLANs tagged, untagged frames dropped; a trunk would add other VLANs and, with
  native management, put the management VLAN untagged). The control dialog lists them (with the takeover preview too)
  and the operator takes the selected ones into the device intent (`GET/POST …/devices/{id}/ports-as-is`, audit
  `device.intent_as_is`, nothing is deployed – the intent only starts to match the device). The takeover takes nothing
  by itself: with such ports it needs `confirm_ports` (the dialog names them). A port taken this way does not get a new
  site network automatically.
- **Bonds are never renamed or taken apart**: on a managed device a bond made by hand (comment other than `mtc`) is
  left as it is, its members are not bridge ports of the model and the preview warns about it. On a takeover (clean
  configuration, `build(clean=True)`) such a bond would disappear – a blocker until it is taken into the intent as it is
  (`switchcfg.bonds_as_is`, including `"native": false` for a server bond with tagged VLANs only) or removed in WinBox. An intent bond with the same members
  as a device bond under another name keeps the device's name; an existing bond is taken under management only by
  setting its comment to `mtc` (a removal + a new bond drops the link – on 2026-12-16 `bond1` → `bond-mtc1`).
- A managed device always has its manageable modules in `manage`; the observe/manage switches are gone (a monitored
  device is only read, see "Monitored and managed").

### Rejected adoption from the one-line command (December 2026)

`/adopt/{token}` and `/adopt/{token}/register` on a rejection (an invalid or used token, a device already under management,
RouterOS v6, an invalid identity) return **200** with the script `:error "mtc: …"`. On a 4xx RouterOS `/tool fetch` ends
only with "Status 400, Bad Request" and does not save the file, so the technician did not see the reason. The rejection "already under management" is recorded
in the audit (`device.register_rejected`, with `device_id` if the device is in the same customer) and the Add device dialog
shows it via `GET …/adoption-rejections?since=` instead of an endless "Waiting for the device".

## One-step adoption (stage 2b)

The adoption dialog has a name, a role (**Switch** / **AP + switch** / **Monitor only** – default by model:
cAP/wAP/hAP… → AP + switch when the site has networks; CCR/RB5009/hEX… → monitor only) and an AP group.
`POST …/devices/{id}/approve` with `mode` starts the chain in `device.adopt_flow` (migration 0023), which
the worker advances (`adoptflow.run_all`, step `adopt`):

`provision` → `inventory` (fresh after approval) → `wifi_pkg` (an AP with the wrong driver: `wifi_package`,
restart, a new inventory) → `takeover` → `takeover_wait` → `wifi` → `done`.

- **factory / simple** → a clean takeover without asking (plan `takeover`, backup, reset, revert from the backup
  on an outage), approved under the user who approved the adoption.
- **conforming** (VLANs on one bridge `bridge`) and **custom** → `needs_confirm` (no device becomes managed without a reset
  since December 2026; the message counts the ports that carry something else today);
- **custom** → `needs_confirm`: a banner at the device "Overwrite from scratch" / "Keep for monitoring"
  (`POST …/devices/{id}/adopt` with `action` overwrite / monitor / retry).
- Waiting with an explanation in `msg` (a site without networks, an AP without a managed switch with CAPsMAN) is retried;
  the site CAPsMAN is chosen automatically (the first managed switch with the most ports) when the site has none and has SSIDs.
- The `wifi` step deploys the site Wi-Fi (autoapply), so a new AP broadcasts without further clicking.
- A monitored device can be taken over by the same chain (`action: manage`, the buttons "Manage as switch /
  AP + switch" in the Overview). Without the right to approve, the takeover plan stays for approval.

## Time and DNS of managed devices (stage 3a)

- The controller is an NTP server (chrony from Debian, a package dependency). `mtc-admin netsvc-apply` (root,
  `mtc-netsvc.path` on request from the UI, postinst, wizard) writes `/etc/chrony/sources.d/mtcontroller.sources`
  (the controller's time sources from System → Time and DNS, regional by default) and `/etc/chrony/conf.d/mtcontroller.conf`
  (`allow`: in local mode private networks, in remote mode the tunnel pool) and turns off the default `pool` in chrony.conf
  (original `chrony.conf.mtc-orig`). State for the UI `netsvc-status.json`; `mtc-admin doctor` reports a missing configuration.
- Managed switches and APs always have NTP `tunnel.controller_ip` and DNS from the administration (empty = from DHCP).
  The model carries `ntp_ctl` and `dns_servers`; the takeover sets them, the reconcile keeps them (with revert) and the
  reconcile fingerprint includes NTP and DNS. The site NTP policy applies only to monitored devices with the NTP module.
- Settings in `system_setting` (key `netsvc`, operator only), a change is audited (`system.netsvc`).

## Isolation of managed devices and packages via the controller (stages 3b, 3c)

- **Isolation (local mode only)**: managed switches and APs have `mtc isolate` rules in `chain=output` –
  the device's own traffic only to local/broadcast/multicast addresses, private networks (RFC 1918, 100.64/10,
  169.254/16), the controller and DNS from the administration; the rest drop (IPv6: only link-local, multicast, ULA).
  Client traffic through the bridge does not pass chain output. The takeover deploys the rules, the reconcile keeps them.
  In remote mode there is no isolation (devices need the internet to reach the SSTP concentrator).
- **The exception** "Allow internet access" (`device_intent.internet`, migration 0024,
  `PUT …/devices/{id}/internet`, admin, audit `device.internet`) removes the rules by a reconcile.
- **Packages via the controller** (`pkgmirror.py`): for isolated devices the worker (step `pkgmirror`) downloads
  packages from download.mikrotik.com into `<data_dir>/pkg` (old ones removed after 45 days), the device takes them from
  `/api/checkin/pkg/<file>` with the check-in key. The `upgrade` / `wifi_package` command waits in the queue
  until the packages are at the controller. Update = downloading all enabled packages and a restart.
  The available channel version is found out by the controller (upgrade.mikrotik.com `NEWESTa7.<channel>`, every 6 h) and filled
  into the isolated device's inventory; the rest (version approval, staged update) works unchanged.
  x86/CHR only with the exception so far.

## Interface cleanup, easier adoption, design (stage 4)

- **Add device** (a button in Devices, first steps of an empty site): one dialog – it generates the command,
  waits for the report and offers adoption right away. Below the device list "Found in the network": unmanaged MikroTiks
  that managed devices see as neighbours (MNDP, `platform`).
- **Automatic adoption** (`site.auto_adopt`, migration 0025, off by default, `PUT …/sites/{id}/auto-adopt`, admin,
  audit): a device reported into a site is approved by itself with a role by model (`adoptflow.suggest_target`). The chain has
  the `auto` flag – without asking it takes over only a factory configuration, it stops a simple, conforming or custom one for
  a human decision.
- **Cleanup**: creating a tenant in All sites; alerts and version news in the device panel collapsed into one
  row; a summary without duplicates; takeover into management is not offered for gateways; states and roles in Czech; "Deploy" for DHCP snooping
  and NTP of monitored devices approves the plans right away (a technician keeps them for approval); bridge + DHCP snooping,
  NTP of monitored devices and preparation before mounting (default configuration, Netinstall) are collapsed as advanced.
- **Design**: font 12 / 14 / 16 / 20 px (base 14; small labels only in graphics), the default button neutral and
  only the main one filled (`.primary`, form submission), navigation with icons, first steps in an empty site.

## LACP on managed devices and channel optimization (stage 5)

- **LACP in the device intent** (`device_intent.bonds`, migration 0026): `[{name, ports, mode trunk|access|hybrid, vlan,
  tagged, lacp_rate, hash}]`. Members are any ports (need not be adjacent), 2–8, each in at most one bond; a member
  has no port exception of its own. `switchcfg.build` takes the members out of the bridge ports and adds the bond as one port (an entry
  with the key `bond`); a bond with the uplink is always a trunk and `trusted`. `mgmt_path` recognizes the uplink even through a bond (the first member).
- **Reconcile** (`switchcfg.reconcile`): controller bonds (comment `mtc`) are created and removed before the VLAN table –
  new members out of the bridge → `bonding add` → VLAN table → the bond port into the bridge; removal the other way round. The revert has a fixed
  order: the other steps backwards, restoring removed bonds, the VLAN table, removing new bonds and the members back into the bridge.
  A clean takeover (`config_body`) creates the bond before its port.
- **API**: `POST …/devices/{id}/bonds` for a managed device writes the bond into the intent (`autoapply.bond`, audit
  `device.intent`) and reconciles right away; the bond VLAN is taken from the first port, a profile or manually and is further changed by the port
  editor (it goes into the bond record). A monitored device has no LACP plan (it is only read).
- **Channel optimization** (`rfopt.py`): every AP scan (`rogue.store`) stores what the AP hears into `site_policy`
  module `wifi_scan` (at most 80 networks per AP, valid for 7 days). `rfopt.plan` computes channel interference = foreign networks weighted
  by signal and overlap + own APs that hear each other (a pair without a measurement is estimated). It looks for the channel and in 5 GHz
  also the width with the least interference (narrowing has a cost, the width cap is tried for the whole band), the current channel takes precedence
  unless it is noticeably worse. Optionally it lowers the power of a radio that hears an own AP on the same channel stronger than
  −70 dBm (1 dB per 3 dB, at most 6 dB, not when clients are far away).
- **Deployment**: `GET/POST …/sites/{id}/wifi/optimize` (preview / pinning / `action: reset`). The pinning
  (`site_policy` module `wifi_rf`, audit `wifi.optimize`) takes precedence in `wificfg.manager` over `channels.plan`
  and `txpower.plan` while it fits the policy (width, DFS); it is deployed via CAPsMAN like every Wi-Fi change.
  UI: Settings → Wi-Fi → "Optimize channels" (measuring the APs one by one, a before/after preview, deployment).

## Safer changes and look (stage 6)

- **Cut-off prediction** (`portcfg.lockout_risk`): before a plan is created, a port change of a monitored device is
  compared with the management path (`switchcfg.mgmt_path` – the uplink and whether management is tagged on it). Disabling the uplink,
  changing its PVID with untagged management, PVID = management VLAN and removing the management VLAN from the uplink are refused
  (`LockoutError`); an admin can force them (`desired.force`), commit-confirm stays as a safeguard. For managed
  devices the same is guarded by the model blockers (`switchcfg.build`).
- **Canary in a staged update** (`upgrades`): the first device of the job has `canary` minutes (API default 10).
  After a successful update it moves to the `soak` state; when during watching it drops out, reports another version, stops
  reporting or a critical alert opens on it, the job stops and the rest of the site stays unchanged.
- **Maintenance windows** (`maintenance.py`, `site_policy` module `maintenance`): during a window `notify.deliver` does not send
  new alerts from the site; what is still ongoing after the end goes out, what both arose and ended in the meantime does not go out at all. A running
  staged update also counts as a window. API `GET/POST …/sites/{id}/maintenance`, `DELETE …/maintenance/{id}`,
  audit `site.maintenance_add/_end`. UI: Activity → Alerts → "Maintenance window…".
- **A look after UniFi Network**: a narrow icon bar (76 px, the label below the icon, the full name in a tooltip), the site
  selection in the top bar next to the tenant, overview tiles with a state dot, calmer table headers, blue
  `#006fff`. Everything as a block at the end of `style.css` (the original rules stay above it).

## Clients over time, topology as a tree, QR for MFA (stage 7)

- **Client sessions** (`client_session`, migration 0027): in `clients.record` (every 5 min) the worker opens / confirms a session
  (`seen_at`) for present clients and ends it for the others. A session unconfirmed for more than 20 min (the worker stopped,
  the site offline) ends at the last confirmation. Retention 90 days together with the client history.
- **Time travel**: `clients.timeline` (counts total / Wi-Fi per 5 min up to 4 h by period) and `clients.at`
  (who was connected at a given moment). API `GET …/sites/{id}/clients/timeline?hours=` and `…/clients?at=ISO`.
  UI Clients: a chart with a slider (24 h / 7 days / 30 days), a switch All / Wi-Fi / Cable, search, a network filter
  (VLAN, SSID) and devices, the Connection column and signal strength.
- **Topology**: a tree from left to right (a BFS skeleton from the managed device with the most links). Every leaf has its own
  row, the label is in a box, link ports above the horizontal segment at the child; links outside the skeleton as a dashed
  arc, unconnected parts one below another. The canvas has fixed dimensions and scrolls, it does not scale.
- **QR for MFA** (`qr.py`): an own QR encoder (byte mode, level M, versions 1–10, mask selection) without dependencies;
  `auth` returns the `qr` matrix with the otpauth URI, the UI renders it as SVG. The manual key stays as a fallback.

## RouterBOOT with RouterOS, automatic and scheduled updates (stage 8)

- **RouterBOOT right after RouterOS** (`services._firmware_follow`): when after an update requested by the
  controller (an `upgrade` command done within the last 6 h) the device reports the new version in the check-in, it is queued the command
  `firmware`. That verifies `current-firmware` ≠ `upgrade-firmware` on the device itself and only then restarts –
  there is no need to wait for an inventory. A manual update outside the controller is not followed up (no unexpected restart).
- **Staged job** (`upgrades`): the RouterOS step is done only after the follow-up `firmware` finishes and a check-in
  at least 75 s after its confirmation (the command confirms before the restart). Candidates include devices with current
  RouterOS and an older RouterBOOT too – the step `kind: firmware` sends only the `firmware` command.
- **Automation and scheduling** (`autoupdate.py`, `site_policy` module `autoupdate`): in a window (days + time, server local
  time) the worker starts a staged job for devices whose version has been offered for at least `delay_days` days
  (`seen` = when the version was first seen), at most once per 20 h. `scheduled {at, order}` = a one-time start,
  optionally only selected devices; a deadline delayed by more than 6 h expires. API `PUT …/sites/{id}/autoupdate`,
  state in `GET …/upgrade` (`auto`), audit `site.autoupdate`, `site.autoupdate_run`.

## Incidents – outages merged by topology

When a switch goes down, everything behind it stops reporting too. Instead of an alert per device one incident is created
(`incidents.py`, table `incident`, migration 0059):

- **Input**: the open `offline` alerts of one site and the map tree (`infra.site_infra` with the connection memory –
  an unreachable device keeps its last known place).
- **Cause** = the unreachable device closest to the gateway (its parent is reachable or there is none); **consequences** = the unreachable
  devices below it (`plan`). An incident is created from two devices, a lone outage stays an alert.
- **Why** (`cause_of`): the map root → `gateway` (internet, power, gateway); otherwise the parent's port towards the cause
  from its inventory read **after** the outage began: no link → `link_down` (cable, module, power), with a link →
  `no_response` (freeze, configuration, management network); without fresh data or behind an unmanaged element → `unknown`
  and it is refined in the next run.
- **Run**: the worker step `incidents` right after `alerts`, before `notify`. Alerts get `incident_id` and
  `incident_role` (`root` / `effect`); `incident_quiet` marks that their own notification was replaced by the incident.
  When the cause passes or a single device remains, the incident closes (`resolution`: how long it lasted and what did not
  return) and the remaining open alerts are released – they are reported separately or enter a new incident.
- **Notifications** (`notify.deliver`): one message at the start, one at the end, optionally a reminder. So that the first
  message already has the cause and the consequences, outages wait `wait_s` seconds (a lone one too); an outage that ends
  earlier is not sent. Muting the cause's alert and the site maintenance window apply to the incident too.
- **Site settings** `site.incident_conf` (`merge`, `wait_s` 0–600, `effects` = consequences separately too,
  `remind_h` 0–48), API `GET/PUT …/sites/{id}/incident-conf`; `GET …/incidents[?all=1]`,
  `POST …/incidents/{id}/ack` (acknowledges the members too, audit `incident.ack`).
- **Interface**: Activity → Alerts – the incident card (cause, the tree of affected devices, timeline), a switch
  Incidents / Individually, resolved ones within 7 days, merge settings. The bell counts an incident as one thing.
- **Not yet**: other kinds of causes (loop, STP, WAN without a gateway outage), highlighting in the map, "who is handling it".

## Interface translations (stage 9)

- **The source language is Czech** and the Czech text is at the same time the key (like gettext). In JS texts go through `__("…")`
  and the tag `` __`… ${x}` `` (the key has `{0}`, `{1}` instead of values); static HTML is translated on load by
  text nodes and the `title` / `placeholder` / `aria-label` / `alt` attributes.
- **Loader** `static/i18n.js`: the language from `localStorage mtc-lang`, otherwise by the browser (cs/sk → Czech, otherwise
  English). For a language other than Czech it downloads `/i18n/<code>.json`, translates the DOM and only then starts `app.js`
  (`window.MTC_DICT`, `MTC_LOCALE` for the date format). A missing dictionary or text → Czech.
- **Dictionaries**: `src/mtcontroller/i18n/<code>.json` (`language`, `code`, `locale`, `strings`), `template.json` is
  an empty template. Custom and modified dictionaries in `<data_dir>/i18n/` take precedence text by text and survive
  an upgrade. `GET /i18n/index.json` (the list of languages) and `/i18n/<code>.json` are public – the login needs them too.
- **Tools**: `tools/i18n.py template | check <code> | sync <code>`; the test `test_i18n.py` guards the completeness
  of English, matching placeholders and surrounding spaces. `tools/i18n_wrap.py` is a one-time conversion of old code.
- **Texts from the server** (API errors, alerts, check findings, plan steps): the server stays in Czech – Czech is
  the source language there too and goes unchanged into notifications, the audit and the log. The browser translates them with the same dictionary:
  `tools/i18n_py.py` extracts templates from Python (AST; an f-string → `{0}`, `{1}`…, concatenation via `+` as one
  text, condition branches separately; it takes texts with diacritics and exception arguments, skips docstrings,
  SQL, logging, audit, `cli.py`, `migrate.py`, comments of generated files) and `tools/i18n.py` adds them to the
  keys from JS and HTML. `app.js` has `trServer(text)`: exact match → a template with values (the values are
  translated too, a single capitalized word is taken as a name from the user and left alone) → by parts
  separated by `; `, `: `, ` · `, ` – `. `api()` uses it to translate the error `detail` and in responses only the fields from `TR_KEYS`
  (`message`, `text`, `summary`, `fix`, `warnings`, `reason`…), never `name`, `note`, `label` or other data
  entered by the user. A template with almost no fixed text ("na {0}") must not swallow an untranslated sentence. The test
  `tests/ui/trtest.js` (from `test_ui.py`) guards that against the real `en.json`.
- **Outside the browser** (`translate.py`): the same procedure as `trServer`, only in Python (a test guards that both give
  the same result). It is used by notifications (e-mail, webhook, Talk – the `language` of the `[[notify]]` target, otherwise
  `language` in `config.toml`, default `cs`), `mtc-admin recovery-kit` and the installation wizard. A text without diacritics
  is marked for translation by `_T("…")`.
- **Command line** (`mtc-admin`): every message, the `--help` overview (`cli.COMMANDS`) and the option help go through
  `cli.tr` – the controller `language` from `config.toml`; without a configuration file (or when it cannot be read) the
  locale (`LC_ALL` / `LC_MESSAGES` / `LANG`, otherwise English). `SystemExit` texts are translated in `cli.main`, so the
  code keeps raising the Czech key. Raw values (keys, scripts, backup file names) are printed untranslated.
- **Installation scripts** (`deploy/install.sh`, `deploy/common.sh`, the package `postinst` / `postrm`): `mtc_msg "Czech"
  "English"` – Czech when the controller language (or, before the first configuration, the locale) is Czech, English
  otherwise. The wizard language is not known yet at that point, so the scripts have only these two.
- **Logs** (journald) are in English and are not translated – they are for searching and for bug reports.
- **The installation wizard** (`setup.html/js`) runs through the same loader (`i18n.js`, dictionaries at `/setup/i18n/`,
  public without the code). The language is chosen on the first screen (stored in `mtc-lang`, so the administration
  takes it over too), the wizard's server responses are translated by the `X-Lang` header, the chosen language goes in the plan
  into `config.toml` (`language`, the comments in it too) and the recovery data are written in it. The default country and time
  zone are taken from the browser, not hard-coded Czechia.
- **Incomplete language**: what the dictionary lacks is filled in by English (not Czech) – `translate.load_dict` returns `fallback`
  and `/i18n/index.json` has `done` at the language (the percentage of own texts), the language selection shows it. The smallest useful
  translation is the installation wizard: `tools/i18n.py setup <code>`; the test `test_translate.py` guards that every
  dictionary in the package has it complete. The package has German, Polish and Spanish this way (`de`, `pl`, `es` – only the wizard,
  the recovery data and its errors; a machine translation without proofreading by a native speaker).
- **The audit** is not translated: records are language-independent action codes (`device.adopt`, `site.update`…).
- **Not translated yet**: server texts without diacritics outside the exceptions and the `_T` marking. Guide for translators:
  `docs/TRANSLATING.md`.

## Managed gateway – gateway mode, step 1 (stage 10)

The gateway is a managed device like a switch: the same takeover (backup → reset → bootstrap → revert from the backup
when the controller does not confirm within 12 min), the same bridge with VLAN filtering, the same reconcile with commit-confirm.
In addition the model has the `gw` part (`gwcfg.py`):

- **WAN**: a port outside the bridge (the entered one, otherwise the port of today's default route); DHCP / static address / PPPoE,
  optionally in the provider's VLAN (`wan-vlan`, `pppoe-wan`). The PPPoE password is a device secret
  (`secret_kind` `wan_password`, migration 0028) – neither the model nor the plan carries it, it is filled into the bootstrap only when
  it is issued to the device; the preview has a mask.
- **Site networks**: every network with a subnet gets an address on the gateway (the management network on `bridge`, the others on
  `vlan<id>` above the bridge – the bridge is a tagged VLAN member), a DHCP server `mtc-v<id>` (range and lease time can be
  overridden) and DNS (the gateway itself, or the network's DNS). A network without a subnet stays L2 only.
- **Zones** by network purpose: mgmt→MGMT, lan→LAN, hoste→GUEST, iot→IOT, kamery→CAM, voip→VOIP, jine→OTHER,
  plus WAN. Default policies: every zone to the internet, MGMT and LAN to all internal networks, the others not between
  each other; router management (`mtc-admin`) only from MGMT networks (otherwise LAN). The rules are rendered by `fwmatrix` (comments
  `mtc-fw: …`), masquerade on WAN. Controller management rules (`mtc: …`) are created only after the firewall and are moved
  above it.
- **Gateway settings** are in `site_policy` module `gateway` (`{device_id, wan, dhcp}`), one gateway per site;
  API `GET/PUT …/devices/{id}/gateway`. UI: device detail → the Management tab.
- **Reconcile** (`gwcfg.reconcile`, called from `switchcfg.reconcile`): adding/removing/changing a network (interface,
  address, DHCP), zone membership, a new zone (router services, traffic inside the zone), policies between zones
  and the `mtc-admin` list (inventory section `fw_admin`). Removed DHCP servers are removed before new ones are created
  (only one may be on an interface). A gateway from the firewall role default configuration (`mtc-lan`, 192.168.88.0/24)
  is converted to the site networks by the reconcile – but only after the gateway settings are saved; without them it is not reconciled.
- **Cannot do yet**: changing the WAN in operation (only at takeover), editing the zone matrix in the UI (step 2), a second link
  (step 3), port forwards, IPv6 prefixes, VPN. Not verified on real hardware.

Interface: the device detail has a **Management** tab (general data, takeover, exceptions, gateway) instead of a collapsed
block in the Overview; the site settings have sections on the left one below another; the header has a quick search (Ctrl+K) across
sections and devices.

## Site timeline (stage 11)

`timeline.py` composes onto one axis events the controller already collects (nothing new is stored): alerts
(raised / cleared), `port_event` (link, speed, PoE, neighbour, loop), `client_session` (client connect /
disconnect), `wifi_event` (roaming, failed login), `config_plan` (done / failed /
reverted) and human interventions from the audit (target `site:` / `device:` of the site; without logins and plans).
API `GET …/sites/{id}/timeline?hours=|minutes=&until=&cats=&device=&mac=` returns events from the newest
(`limit`, default 500, at most 5000) and 48 slots for the chart (count + worst severity) computed from all events of the window.
When there are more events than `limit`, `timeline.thin()` keeps every critical / warning event and picks the rest
evenly across the window – a busy hour must not push the rest of the day out (the scrolling axes load whole
24 h chunks with `limit=3000`).

Two derived categories serve the map: `topo` – topology changes computed from consecutive `infra_snapshot`
rows (a device or an extra node appeared, disappeared or moved to another parent/port; unstable `hub-N` ids are
skipped up the chain and marked "via an unmanaged switch") plus the topology alerts (`TOPO_ALERTS`: offline,
link/ext down, PtMP, S2S, loop, MAC flap, STP flapping, unmanaged switch); `ext` – unmanaged neighbours that
appeared or disappeared in the snapshot.

UI: Activity → Timeline (the default subtab). A chart above the list – a click on a column zooms into the slot;
filters by category, device, client, text search; at each event "surroundings ±5 min" = everything that
happened around it, across devices and clients (finding the cause). Entry also from the device and client detail
(the Timeline button). Port event and alert texts are generated by the server (only in Czech so far), audit actions are
shown by code.

Category `manual`: changes made on a device by hand (`config_change` with `source = 'outside'`, see Manual changes) –
who, from where, the summary and the first commands; `kind` is the decision or `open` (a warning until somebody
decides). What the system closed as the controller's own work (`own`) is left out.

**The vertical axis of the site sections** (map, ports, traffic – `timeAxis` in `app.js`, mockup 54) has one filter of
event kinds for all of them: devices and alerts (`alert`, `topo`, `ext`), ports, clients and Wi-Fi, changes from the
controller (`change`, `audit`), manual changes. A kind that is off is not asked from the server at all (`taxCats`);
clients are off until the person turns them on. "Only problems" keeps warnings and failures. The choice is remembered
in the browser (`mtc.taxHide`, `mtc.taxBad`). A mark carries the icon of the kind of its most serious event and the
number of events merged into it; hovering shows a preview beside the axis (an icon per row, the commands of a manual
change), a click pins it and offers "move the axis here" and "what happened around". The time the person moves to is
shared: another site section takes it over when it is shown (`sync()`), and returning to now in one returns all.
The axes of the logs and of the client analysis keep their own time and have no kinds.

The scale of all axes is one too (`tax.pxh`, px per hour, remembered as `mtc.taxPxh`): the mouse wheel or − / +
change it from 3 px/h (over a week on a screen) to 720 px/h (under an hour); the label between the buttons says how
much time fits. The time under the line stays in place when the scale changes. Shift + wheel moves in time like
dragging. Ticks adapt (15 minutes to a day).

**Neighbours that only blinked** (`porthistory.quiet_neighbors`): a neighbour list of a port that changed and within
30 minutes was back as before, with no link change of that port in between, is left out of the timeline and of the
port history. Discovery records (MNDP/LLDP) expire and return between two inventories; on a network with discovery
limited to one VLAN that made over a thousand "neighbour gone / back" events a day. The events stay stored – only the
views skip the pairs – and a neighbour that is away longer or changes with the link is shown as before.

## Neighbours reported on a VLAN interface (stage 12)

With VLAN filtering on the bridge, MNDP/LLDP comes through the VLAN interface and RouterOS then lists not the port at the neighbour,
but the name of the VLAN interface (`93-bridge`, `vlan10`). All devices of the same VLAN thus looked like neighbours on
one "port" – the map made a star or an "unmanaged switch" out of it and the labels carried the VLAN name.
So `inventory.resolve_neighbor_ports` traces the port: by the neighbour's MAC in the bridge host table
(`on-interface`), otherwise by another record of the same neighbour, and writes `<port>,<original interface>` (the form
RouterOS uses itself – `ether3,bridge`). It runs when collecting the inventory and when reading (`inventory.load`),
so previously stored data are fixed too; duplicate records of the same neighbour on the same port are merged. A neighbour
whose MAC is not in the host table stays as it was.

The site map additionally composes the tree from the bridge MAC address tables (FDB, section `bridge_hosts`): for each
device the port on which it sees the MACs of the other managed devices (all their MACs, not only the one from
the neighbours). From the gateway: a device's uplink = the port where it sees the gateway; parent = the device that sees it on a port other than
its uplink port and has the fewest devices behind that port. It gets a cascade (switch → link → switch → AP) right
even without discovery and with incomplete tables; the ports are known at both ends of the link. The name of a VLAN interface or a
bridge is not shown as a port (port "?"). Without a gateway in the site the original pairwise comparison of neighbours stays.

## Disk space and revert order at takeover (stage 13)

A 16MB flash often has 1–3 MB free and with a full disk RouterOS writes a truncated file without an error. Therefore:
the controller does not allow the takeover when the inventory reports less than 1 MiB of free space (`switchcfg.space_blocker`);
the device checks for 512 KiB before the backup and after writing the backup and the bootstrap 64 KiB must remain, otherwise it deletes both files
and the reset does not start. The same double check is in place for packages downloaded from the controller (`pkgmirror`,
package size + 256 KiB beforehand, 64 KiB after the download). An update via `/system package update` is
not blocked – there RouterOS handles the space itself.

After the reset the bootstrap creates `mtc-revert`, `mtc-confirm-tick` and the timer `mtc-confirm` with the very first commands,
outside the main `{ }` block and without local variables – before waiting for the ports. A hung, erroneous or
truncated rest of the script thus does not stop the revert from the backup.

## Availability and deviations from the normal (stage 14)

`baseline.py`. Device **availability** is computed from `offline` alerts (raised–cleared), the window at the earliest from
adoption; the API `GET …/sites/{id}/availability?days=7|30|90` returns the percentage, the number and length of outages and a value
for each day. UI: Activity → Availability (a strip of days, click = the device timeline).

**Device normal**: the worker (`baseline.sample`) counts every fresh inventory into `device_hourly`
(CPU, memory; migration 0029, RLS). `baseline.anomalies` compares the last completed hour with the same hour
of the day over 14 days (CPU, memory from `device_hourly`, the traffic of the busiest interface from `interface_hourly`) and on a
significant deviation (3 standard deviations and at the same time an absolute threshold) opens the alert `anomaly` (warning, subject
= `cpu` / `memory` / `traffic` / `traffic_low`). It needs at least 5 days of history; the alert clears by itself as soon as
the next hour comes out normal. Hours are compared in UTC (the same hour of the day is the same in local time too,
except for the week with the clock change).

## Look 2 – after UniFi Network (stage 15, step 1)

The direction approved over the mockups: a narrow strip of icons without labels (52 px, the label in `title`), a thin flat header,
a white surface without cards and shadows, dense tables (row 34 px, font 13 px), one blue as the accent, actions as
blue links. The second navigation level is a **collapsible left panel** (`.ux`): at the top the section's view switch, below
it search and filter groups, at the bottom links with actions; the content (table) on the right over the full height. The panel
is hidden by a handle on its edge (`.ux-toggle`, the choice is remembered per section). Technically: the section card is
a grid `[panel | content]`, the subtabs (`.pane`) have `display: contents`, so their `.ux-side` and
`.ux-main` fall into the grid columns without changing how subtabs switch. Done: skeleton, Devices (List,
Ports), Clients. Remaining: Overview/Map with the device panel, Events, Settings, a narrow detail panel.

Step 2 (side panels and the timeline at the map): generic **filter groups** (`facetGroups` in `app.js`) –
checkboxes with counts, counts respect the other groups, a group can be collapsed (remembered), long lists
have "N more…". Devices: type, management, to resolve (alert / update / security finding),
RouterOS, model, site; the switch **Sort by topology** (the parent, its children below it, indentation by
depth – from `uplinks`). Clients: state, connected to, Wi-Fi network, VLAN, vendor. **The timeline next to the map**
(`#infra-tl`): site events from the `timeline` API on a vertical axis (now at the top, 6 h / 24 h / 7 d), clustered
marks by severity; a click highlights the affected devices in the map and offers "what happened around" in Activity.
The map axis asks only for `cats=topo` (+ `client` when clients are shown in the map, filtered by the wired / Wi-Fi
switches, + `ext` when unmanaged devices are shown) and reloads when that set changes. Layout modes: the device
list (‹ tab) and the timeline (◷ button) can be hidden independently, and ⛶ shows the map over the whole area
under the header (`.infra.full`; Esc or leaving the section returns it).

## The Ports section (stage 15, step 3)

A separate item of the left bar (`view-ports`, state `pm` in `app.js`) – an overview of the ports of the whole site after the
UniFi Ports pattern. Read-only; bulk port editing and MLAG stay in Devices → Ports of all switches.

- **Data:** `GET …/sites/{id}/ports` (`porttools.site_ports`) returns at a port additionally `rate`, `poe_status`, `poe_w`,
  `stp_role`, `sfp`, `peer` (a managed neighbour `{device_id, device, port}` – the opposite port from the neighbour's
  `interface-name`) and `clients` (wired clients seen on the port within the last 20 minutes); the response also has the list
  of the site's `networks` for VLAN names.
- **Left panel:** device selection (or all ports), the switches Port diagram / Connected devices / VLAN /
  Traffic (stored in `prefs.pm`) and filter groups (`PM_FACETS`: state, link speed, PoE, what is connected,
  native VLAN, STP, profile).
- **Diagram:** port tiles in two rows (as on the MikroTik front panel: even on top, odd at the bottom), SFPs separately; the colour by link speed, marks
  PoE / uplink (STP root port) / bond, above and below the tile the name of what is on the port. Ports outside the filter turn grey,
  a click selects the port (the table and the chart narrow down to it).
- **VLAN:** the native VLAN of each port and for each network a grid tagged / native / not on the port.
- **Traffic:** an rx/tx chart over 24 h from `/devices/{id}/traffic` – the sum of the device's physical ports, or the selected port.

## Ethernet port health (stage 16, step 1)

Module `porthealth.py`, table `port_error_hourly` (migration 0030, RLS, check 20d).

- **Collection:** the inventory additionally reads `rx-packet`/`tx-packet` from `/interface` and the section `ethernet_stats`
  (`/interface/ethernet` with the counters rx-fcs-error, rx-align-error, rx-fragment, rx-jabber, rx-too-short/long,
  rx-overflow, tx-late-collision, tx-collision, rx/tx-pause…). The section is separate from `ethernet` so the changing
  numbers do not move the configuration fingerprint; its failure is not an inventory error. Which counters the chip keeps differs –
  missing ones are not counted and the summary rx-error + tx-error (`generic`) remains.
- **Increments:** RouterOS counters only grow, so when the inventory is stored `porthealth.record` subtracts the previous
  state and adds the difference into the hourly row. A counter drop (restart) skips the port in that step; a previous state
  older than 2 h is not used. The last SFP optical power also goes into the row.
- **Rating (`evaluate`):** the ratio of errors to frames over the last hour. A warning from 20 errors and 0.01 % of frames,
  serious from 100 errors and 1 %; without a frame count absolutely from 100 errors. The dominant error kind determines the hint
  (FCS = cable/connector/interference, late collisions = duplex, overflow = overload…). Ordinary collisions, pause frames
  and dropped packets are recorded but are not errors.
- **Alerts:** `port_errors` (now by ratio and with the error kind, formerly absolutely ≥ 100/h from `interface_hourly`)
  and `sfp_power` – received power at least 3 dB below the average of the previous 7 days (≥ 24 hourly values).
- **Interface:** `site_ports` returns at a port `health` `{level ok|note|warning|critical, why[], errors_1h,
  errors_24h, ratio, top, kinds, drops, pause, collision, link_downs, sfp_rx, sfp_usual}`; `why` are codes
  (`errors`, `flap`, `sfp`, `half`, `slow`), the UI composes the texts. The Ports section: a mark on the tile, the filter
  Port health, the column Errors 24 h and the detail of the selected port with the hourly course
  (`GET …/devices/{id}/port-errors?interface=&hours=`).
- The thresholds are an estimate, not yet verified on a real device (nor which counters REST returns).

## Wireless links (stage 16, step 2)

Module `wlink.py`, tables `wlink` and `wlink_sample` (migration 0031, RLS, check 20e), worker step `links`.

- **What a link is:** a registration of a wireless client whose MAC is a wireless interface of another managed
  device of the same site (`find_links`). Side A = AP/bridge, B = client. Links are searched for from inventories
  every 10 minutes; a vanished link is not deleted (history, outage alert).
- **Measurement every 5 minutes (`measure`):** a fresh registration row from both sides (signal, negotiated rate,
  for the old driver SNR and CCQ), noise from the monitor of interface A (if the driver gives it) and from A a ping 10× every 200 ms
  to B's address in the shared network (`ping_ip`) – loss and latency. An unreachable side B does not cancel the measurement
  (it is typically behind the link); an unreachable side A = no measurement (handled by the offline alert).
- **Normal and rating:** `usual` = the median over 7 days (at least 36 measurements). `deviations` reports a signal drop
  ≥ 6 dB, a rate below half of the normal, loss ≥ 2 %, noise growth ≥ 6 dB, a difference of sides ≥ 10 dB, without a normal
  signal ≤ −78 dBm; plus ≥ 3 reconnects in 24 h. `score` 0–100 and the state ok / degraded / bad / down. The average
  of the last 3 measurements decides, the last one decides about an outage. Weights and thresholds are an estimate.
- **Alerts:** `link_down` (critical) and `link_degraded` (warning, critical in the bad state) on side A's device;
  a link can be muted (`muted`, audit `wlink.mute`).
- **API:** `GET …/sites/{id}/links`, `GET|PUT …/links/{id}?hours=` – a course of at most ~290 points (longer periods are
  averaged in segments, loss by maximum) and `episodes` = continuous deviation periods.
- **Interface:** Devices → Links. A list with the state, the link card: the bands Traffic (from `/traffic` of interface A), Signal,
  Link rate, Loss and latency, CCQ, Noise on a shared timeline; deviation periods shaded across
  all bands, the normal dashed, hovering shows the values at that moment, below the chart a list of periods.
- **60 GHz (w60g):** the inventory reads `/interface/w60g` and the monitor of each interface (`wgig_monitor`); the link is recognized
  by `remote-address`. The measurement takes RSSI, `tx-phy-rate` and `tx-packet-error-rate` from the monitor (stored as
  quality = 100 − error rate in the `ccq_*` columns, in the UI "Transmission quality"). There is no noise or connection time here.
- **Map:** the line between two devices with a link between them is dotted in the state colour with the ≋ mark; a click
  opens the link card (`openLink`).
  The Topology tab has the same marking (`drawTopology`); a link the neighbours did not report is added there as
  an edge from the measured links. In the map the ends of a wireless link have the ≋ mark instead of a port number.
- **Throughput:** a button on the card runs the existing `bwtest` test (A → B to `ping_ip`, 10 s, TCP, both directions)
  and shows the last result.
- **Still missing:** channel utilization, a spectrum scan, PtMP for 60 GHz (several stations on one AP). Not verified on a real
  device – especially the names of the w60g monitor fields.

## Restoring a backup on another server / another version (addition)

- The backup manifest additionally carries `pg_major` and `hosts` (`ui`, `checkin`, `sstp`). Older backups without them: the PostgreSQL
  version from the dump header (`pg_restore -l`), the addresses from `config.toml` in the backup.
- `sysbackup.report` assesses an unpacked backup: `problems` (the restore will not work – a newer schema, a newer
  PostgreSQL, a missing DB or master.key) and `warnings` (the addresses do not lead here, a backup from another server).
  `restore` does these checks before it touches the database; this also applies to a restore from the wizard.
- `mtc-admin restore FILE --check` = only a report, return code 1 on a problem. A restore over existing data makes
  a safety backup (`reason = pre-restore`), and does not start if it fails (`--no-safety-backup` skips it).
- A data downgrade (a newer backup into an older application) is deliberately not done.

## Look 2, step 4: the header and the detail panel after mockups 1 and 2

- **Header:** a brand with a name, the fields "Customer" and "Site" (the label inside the frame, a native
  `select` stays inside), next to the customer the **Management** menu (`#tmenu`) with the items Sites / Users / System – those are no longer
  in the left strip (that is only for the site). The buttons still have the id `nav-<key>` and are built by `buildNav`.
  On the right a bell with the count to resolve (the same number as the Activity badge, `setBadge`) and the user menu (`#umenu`:
  password change, language, logout). Before login the language switch is in the header, after login it moves into the menu.
- **Device detail:** the panel on the right is narrower (600 px) and the list next to it stays visible and clickable; the ⤢ button
  widens it (`prefs.detailWide`). Header: name, below it model · role · state, actions on their own row. The first two
  alerts are coloured bars right away (`#d-banners`), the rest stays in a collapsed list. Tabs are underlined.
- Remaining from the mockups: renaming terms across the whole application (tenant → customer is only in the header so far), a dropdown
  customer selection with search, the "Connected" overview in the detail after mockup 2.

## Restart windows and uplinks as anchors (December 2026)

After an update the timeline filled with port drops, "connected elsewhere" events and alerts, and the map rearranged
itself – although nothing happened but the restart the controller itself had ordered.

- **Restart window** (`restartwin.py`, nothing stored – read from `device_command`): opens when an `upgrade`,
  `firmware`, `reboot` or `wifi_package` command is sent and lasts 20 / 10 / 8 / 15 minutes. It covers the device and
  everything below it in the settled map (`infra_state.parent`). While it lasts `alerts.reconcile` does not open
  `offline`, `tunnel_down`, `rest_unreachable` and `port_flapping` for the covered devices (a device that stays down
  gets its alert when the window ends), and the timeline leaves out their port events, map changes, map alerts,
  neighbours "leaving" them and the link drop on the parent's port towards the restarted device. Instead there is one
  event `topo/restart` ("Update of X to 7.y – restart, N devices behind it without connection · M related events
  hidden"). A restart nobody ordered from the controller has no window – everything is shown.
- **Uplinks are anchors** (`infra.learn`, migration 0074): the map memory keeps the link-drop counters of the settled
  uplink (on the device and on the parent's port) from the last time the connection was confirmed. A different parent
  wins after the usual `HOLD` / `HOLD_SURE` steps only when the uplink really went down since (a counter changed, the
  port is not running, the device is not online) or it cannot be told (no counters – a wireless uplink). While the
  uplink never dropped, a different result is noise and wins only after `HOLD_STEADY` (12 steps = an hour – the safety
  net for a wrong first placement). A counter that changed while the connection still looked the same keeps the old
  baseline for 30 minutes (`downs_at`), because the other end may report the new neighbour one inventory later.
- A device leaves the map only when it is removed from the site; "disappeared" is never derived from missing
  neighbour data.

## Look 3 – one calm system (December 2026)

A consistency pass over the whole UI after the UniFi screenshots (mockup "Vzhled 3", the last block of `style.css`).
Colour only where it carries a state – a dot, a number, a word; white surfaces (the overview on a light grey page with
white cards); headings in sentence case in the text colour; one page header in every section (`.site-head`: the title
left, the views right – Devices, Ports and Clients included, in `.ux` the header spans both columns above the filter
panel). The overview health tiles, the alerts in the device panel (`.dd-banner`, `.d-attn-i`), banners and the firewall
matrix are neutral with a coloured edge, dot or word instead of pastel fills; the device row is on one line (name,
serial number, groups); the handle hiding the filter panel is a round button on the divider line. Fixed on the way:
the bottom bar on a phone was a column and between 761 and 820 px the menu stood above the content.

## Controller backups: own section, tiered retention, Dropbox

- **Section:** Management → Backups (`view-backups`, operator only); the card moved here from System.
- **Retention (`retention.py`):** the last `keep` + `weekly` + `monthly`; from a period the oldest backup stays
  (it is then not overwritten in the cloud). The time is taken from the file name, files without a time are not deleted. The plan
  (`system_setting.backup`) carries `weekly`/`monthly` for the server, targets have the columns `keep_weekly`/`keep_monthly`
  (migration 0032). Used by both `sysbackup.prune` and `cloudbackup.upload_one`.
- **Dropbox (`cloudbackup.Dropbox`):** OAuth with PKCE without a redirect and without the app secret –
  `device_start` returns a link (`paste: true`), the admin pastes the code via the `code` action (`auth_code`). Upload
  in one call up to 100 MiB, larger in a session in 8 MiB parts (`upload_session/start|append_v2|finish`), listing
  `list_folder`, deleting `delete_v2`. Verified only against a mocked API.

## Device backups (selection, customer rules, versions)

Module `devbackup.py`, migration 0033 (`device.backup_enabled`, `backup_error`, `backup_retry_at`, table
`device_backup_policy` with RLS, check 20f). UI: Settings → Device backups.

- **Selection:** backups can be turned off for each adopted device (managed and monitored-only alike).
- **Rules (one per customer):** `follow` = the deadline and retention by the controller backup plan,
  `custom` = an own interval and retention (the last N + weekly + monthly versions, `retention.select_dated`),
  `only_changes` (default since migration 0073, turned on for all customers) = a new version only on a configuration change:
  an identical export only moves `device.backup_at` (the UI shows "no change since <last change>", column "Last check")
  and `prune` first drops scheduled versions identical to the previous one – the first version of each state, the
  backups before a change and the newest stay. The default otherwise: daily, 365 versions. `worker.run_backups` takes only selected devices older than the customer's cutoff
  (`devbackup.cutoffs`), after storing it prunes versions (`prune`); an error is recorded at the device and the next attempt is after an hour.
- **Versions:** `GET …/devices/{id}/backups`; `…/backups/{bid}/diff?against=latest` = what a revert to the version would
  change (passwords masked). Downloading the export stays only for the customer's admin and is audited.
- **Part of the controller backup:** the versions are encrypted in the DB, so they are in every controller backup and in the cloud.
- **Restore (manual, on site):** `POST …/backups/{bid}/restore-script` with the admin password returns
  `backup.restore_script` – a raw export stops at the first error (a real case: `/ip service set www-ssl
  certificate=mtc-rest`, the certificate is never in an export, so after a reset nothing past that line was applied).
  The script wraps every command in `:do { } on-error={ }` (a counter and the log line `obnova: nejde …`), leaves out
  `certificate=` in `/ip service` and keeps www-ssl / api-ssl off, drops the safeguard leftovers (mtc-revert,
  mtc-confirm…), creates the bridge without VLAN filtering and switches it on at the end, starts with `:delay 15s` and ends
  with the admin password (after `no-defaults` admin has none) and `obnova: hotovo, chyb: N`. Steps in the dialog:
  upload, `/system reset-configuration no-defaults=yes skip-backup=yes run-after-reset=…`, the log, then
  **Re-establish management** (`POST …/devices/{id}/reprovision`, `services.reprovision_device`): a new service-account
  password, `state = provisioning`, the pinned fingerprint cleared, queued commands and unfinished plans cancelled, the
  provisioning queued – the device authenticates with its check-in key, reports the new REST certificate and the worker
  adopts it as usual; site, role, intent and management stay. Audit `device.backup_restore_script` (without the password)
  and `device.reprovision`. The script also restores the device's check-in key – only for the same unit.
- **Not verified on a device:** the protected import after a reset on RouterOS 7.25 (CRS328) and whether every line of a
  real export goes through. Not built yet: a binary `/system backup` next to the export, a restore started by the controller.

## Location of clients behind an unmanaged switch ("phantom clients under an AP")

Problem: an AP connected via a dumb switch or a foreign wireless link sees the MAC addresses of the whole network on its ethernet
and does not hear any managed neighbour (MNDP/LLDP) over such a segment. Formerly the uplink at clients was recognized only
by neighbours, so the AP port came out as an edge port and wired clients "fell" under the AP.

- `clients.port_kinds`: from the MAC address tables it determines which managed devices are behind each port, and the **upward**
  port (through which the device sees the gateway; without a marked gateway the port with the most managed devices).
- `clients.correlate` splits the places where a MAC occurs into `edge` (nothing managed behind the port), `shared` (a managed
  device is behind the port too) and `up`. The client goes to `edge`; otherwise to the deepest `shared` port (flag `shared`);
  the upward port is used only as a last resort and with the `uncertain` flag. The same MAC on the edge port of two devices =
  `uncertain`. `port_clients` and `unmanaged` say that a port is shared by several clients / an unmanaged switch is behind it.
- `infra.insert_unmanaged`: where a parent leads through one port to a managed child and at the same time wired
  clients hang on it (or several children), it inserts a `hub` node with `guess: true` ("unmanaged switch (estimate)") into the map
  and moves the children and clients under it.
- Evidence instead of an impression (12/2026): a client counts only with the location `shared` (the parent sees it on the port to the child
  and the child at the same time on its upward port) and only when it holds it for `SHARED_RUNS` inventories in a row (`client.loc`,
  `client.loc_runs`, migration 0062). A client that only "hangs" on the port (the child's table does not have it right now,
  roaming, a stale entry) is behind the child. The node carries `why` (the number of evidence clients, the number of children, the port)
  and the map shows it in the label. In the list of unmanaged switches the virtual NICs of one host
  (Hyper-V, VMware, KVM, VirtualBox, Xen, Docker) count as one client.
- Plan – an evidence model of the topology: instead of layered heuristics one graph of evidence. (1) LLDP/CDP/MNDP on a physical
  port, mutual = a cable; (2) pass-through sets from the MAC tables of all VLANs (port A leads to B when B's MACs are on
  A.P and A's MACs on B.Q and the other devices split without overlap – the classic spanning-tree-from-FDB algorithm);
  (3) a bond as one logical port; (4) a switch between devices only where three or more ends cannot be
  connected pairwise; (5) a diagnostic export of the site evidence (with anonymization) for debugging on real data.
- Exception – a proven cable (`infra.cable_pairs`): two managed devices see each other in LLDP/MNDP on a
  physical port and nobody else is seen on those ports. A dumb switch would carry the discovery of other devices too,
  so no node is created there and `correlate` (the `cable` hint from `site_hints`) takes clients "hanging" on such a port
  as uncertain – they are behind the child, only its MAC table does not have them right now. So the list of unmanaged switches does not report them.
- It cannot be found out which port of an unmanaged switch has what, nor how many of them are in a row.

## Watching unmanaged switches and foreign segments

Follows the client location above. Three things:

- **A wireless link between managed devices is not a switch.** From the registrations (`wifi_clients`,
  `wireless_clients`) `clients.correlate` builds a map (device, interface) → peer. A client whose MAC is seen only on such an
  interface is recorded at the peer with the port `?`, `uncertain` and `via_link` (it is somewhere behind the far end of the link).
  `infra.insert_unmanaged(out, wireless)` does not insert an "unmanaged switch" node on ports from the `wlink` table.
- **Records and an alert** (`unmanaged.py`, table `unmanaged_port`, migration 0034). A port is "unmanaged" when at least
  3 wired clients hang behind it (2 = a phone with a computer), or a client together with a managed device. It is recorded
  at every client inventory (`clients.record`). For the first 24 h after the first pass over the site (`site.unmanaged_scanned_at`)
  the findings are taken as the baseline (`baseline`) and not reported. What appears later and lasts 10 minutes raises the alert
  `unmanaged_switch` (warning) until the admin approves it (`approved`, a note, audit `site.unmanaged_approve`)
  or it disappears; an unapproved vanished finding is forgotten after 24 h. API `GET …/sites/{id}/unmanaged`,
  `PUT …/sites/{id}/unmanaged/{uid}` `{approved, note}`. UI: Devices → Links, the table "Unmanaged switches".
- **False findings (fix 3 Dec 2026).** The list contained uplinks (CORE bond1, AP ether1) and ports to directly
  connected managed devices ("1 client + managed device"). Cause: the location only from the MAC tables of one
  inventory – a switch does not always see the gateway MAC on the uplink (CRS with a bond, older APs), so it did not recognize the uplink, and devices
  are read at different times, so a client that had already expired downstream "hung" only higher up. Fix: `clients.site_hints`
  takes from the site map (`infra.site_infra` with memory) each device's upward port, the direct links
  {(parent, port): child} and the ports with an "unmanaged switch" node. The upward port by the map is always `up`. A client only
  on the port to a directly connected child that does not see it at all is `uncertain` (it is somewhere behind the child); when the child
  sees it on its upward port, it is between them and the finding stands. `unmanaged.detect` counts only clients with a certain location.
  Old false findings stop being refreshed and unapproved ones delete themselves after 24 h.
- **Watched segment** (`wlink.watch` / `unwatch`, `wlink.kind = 'foreign'`, `manual`, migration 0035): a segment between two
  managed devices across something unmanaged is created by the admin manually – with the "Watch by ping" button at the port
  in Devices → Unmanaged or by a click on an estimated unmanaged switch in the map (`POST …/sites/{id}/links`
  `{a_device, a_iface, b_device}`, removal `DELETE …/links/{id}`, audit `wlink.watch` / `wlink.unwatch`). `measure` does
  only a ping from A to B's address in the shared network; without such an address the segment cannot be created. Rating, chart and alerts are
  shared with the wireless links. Automatic searching (`find_foreign`) is not used: on a real network it made
  dozens of false pairs and false outages out of ordinary switches; migration 0035 deletes such records.
- **Split in the interface**: the left strip has a separate **Links** section only for radios (Wi-Fi, wireless, 60 GHz);
  unmanaged switches and watched segments are in Devices → Unmanaged.

Limitations: the number of clients behind a port fluctuates (sleeping devices), hence the threshold 3 and the 10-minute wait; a switch with
only 1–2 clients behind it and no managed device is not recognized. A ping over a segment also measures the cabling and the switches on the way, not only
the foreign radio. Not yet verified on a real network.

## Replaying the state in the map (moving the timeline)

The axis next to the map can be grabbed anywhere and dragged (or scrolled with the wheel): the blue line stays, the time moves under it and instead of
"NOW" the chosen moment is visible. After the movement stops (180 ms) `GET …/sites/{id}/infra-at?at=ISO` is called
(`timeline.state_at`): devices with an `offline` alert open at that time, all alerts open at that time and the state of measured
links from the nearest `wlink_sample` (up to 20 minutes back). `itlApply` projects it into the map data (node states, link
colours), above the canvas there is a bar "State at …" with a way back to now. We do not store the topology, clients or utilization over time –
only the state over today's map is replayed. The reach is the axis range (6 h / 24 h / 7 days).

## Time travel in the map and MAC flapping (`timemachine.py`)

Moving the timeline at the map returns the whole map of that time, not only states. `GET …/sites/{id}/infra-at` (`timeline.state_at`)
adds `infra` in the shape of the live map to the existing fields (offline, alerts, link state), composed from three sources:

- `infra_snapshot` (migration 0037) – the device tree, device state, ports (link / speed) and internet links.
  The worker step `snapshots` builds the map every 5 minutes with the same function as the API (`infra.site_view`) and stores it only
  when the signature differs (without CPU, RAM, PoE and clients). The last snapshot before the chosen time applies;
- `client_move` – client moves (device, port, SSID), written by `clients.record` on a change of place. The client location
  at time T = the last move before T;
- `client_session` – who was connected at time T.

When there is no snapshot from that time (before the update), `infra` is null and the interface replays only states over today's map.
Utilization (CPU, RAM) and client signal are not stored over time. Retention 30 days, the last snapshot and the last client location
always stay.

**MAC flapping** (`timemachine.alerts`): a wired client with at least 4 moves per hour that returns to the same
places (number of places < number of moves) raises the alert `mac_flap`; 5 or more such clients at once in a site is
`loop_suspect` (critical). Wi-Fi roaming and uncertain locations (port `?`) do not count. The resolution is given by the inventory
interval – a loop lasting a few seconds is not caught.

## Site overview and internet measurement

The left strip has **Overview** and **Map** separately (Map = the former Infrastructure block with the tabs Map / Topology / STP).

The Overview (`dash.site_dash`, `GET …/sites/{id}/dash?hours=`) only reads what other modules collect:

- on the left a gateway summary (the device with the `gateway` role): device counts, address, uptime, version, internet links
  from `infra._wans` (default routes / DHCP client), data for the month from `interface_hourly`, the site's open alerts;
- chart: WAN interface traffic (the existing `…/devices/{id}/traffic`), latency and loss from `wan_probe`, at the bottom an
  availability strip;
- the busiest APs = the sum of the device's wireless interfaces in `interface_hourly`; the busiest clients = ports
  on which a wired client is alone (port traffic = client traffic; we have no traffic history for Wi-Fi clients);
- being watched: wireless links and watched segments (`wlink`) and ports with errors (`porthealth.site_health`);
- Wi-Fi: authentication success rate from `wifi_event` (connected vs. auth_fail) and the average client signal per AP.

### Overview after mockup 39 (December 2026)

- **Site health** at the top in five parts (`dashHealth`): Internet (the active link, availability, the lowest target
  latency; red without an active link or below 95 %, orange below 99 %), Gateway (offline = red, CPU ≥ 90 % =
  orange), Switches and Wi-Fi from `roles` (the number and offline devices by role; an offline switch red, an offline AP
  orange), Clients (wired / Wi-Fi, weak signal below −75 dBm, authentication below 90 % = orange). A click leads to the section.
- **To resolve** replaced the row of tiles with counts (`ovItems` over `OV_TILES`): only groups with a non-zero
  count are shown, sorted by severity, a click opens the existing click-through with actions (`renderDrill`). Without items "✓ All
  good".
- **Devices**: managed / monitored only / offline / foreign (`counts.managed`, `watched`, `foreign` from `ext_device`);
  a click sets the device list filter.
- **Internet**: the chart as before, below it the gateway links (a click selects the link for the chart) and availability with target latency.
  The period choice (1 h – 30 days) stayed – the unified timeline is vertical and does not suit the overview chart.
- **Wi-Fi experience**: `signal_hist` = the number of Wi-Fi clients in the bands ≥ −50, −50…−60, −60…−67, −67…−75, < −75 dBm
  instead of an average per AP (an average hides a few weak clients); next to it the authentication success rate.
- **Services** from NetFlow (`services`): the top 4 by `flow.service_name` (port and protocol, not recognized applications),
  the rest including the "other" row from flows as the name `""`; without flows the card is not shown.

`wanprobe.py` (table `wan_probe`, migration 0036, worker step `wanprobe`): the site gateway pings
1.1.1.1 and 8.8.8.8 every 5 minutes (5 packets via REST `/ping`). The internet is taken as reachable when at least one target answers;
availability = the share of such measurements. A site without a managed gateway is not measured. Retention 30 days. Link speed
(speed test), flows and applications (NetFlow) are not there yet.

### Map: Topology and Infrastructure, ports with a timeline

- The map has a **Topology / Infrastructure** switch on the left (`mapf.mode`, `localStorage mtc.mapMode`). Infrastructure =
  devices only, cards with ports on the left. Topology = the same tree with clients too and filters on the left (`renderMapSide`): device
  state (only highlights – the others become transparent), wired / Wi-Fi clients, VLAN, SSID and a label choice (the port at a client,
  signal and network at Wi-Fi clients). Filtering happens in the browser over the `…/infra` data. We do not store the 2.4 / 5 GHz band
  of a client, so Wi-Fi is not split. The former Topology tab (a table of links from neighbours) is called Links.
- Ports: the Timeline switch shows the events of the selected device next to the diagram (`…/timeline?cats=alert,port,change
  &device=`), a click on a port event selects it in the diagram. Above the diagram there are alerts about ports with errors and about
  ports behind which a managed device is offline.

### Site settings: left menu, Settings overview and Internet

Settings have a left menu instead of tabs (`#set-tabs.set-menu`, the buttons keep their id `…-btn`, so `SUBTABS.settings`
works unchanged): Overview · Wi-Fi · Networks · Internet · Port profiles · System (Device backups, System and deployment).

- **Settings overview** (`loadSetOverview`) composes blocks from existing APIs: Wi-Fi from `…/wifi` (SSIDs from radios in AP
  mode, AP count, bands, clients), Networks from `…/networks` (VLAN, subnet, DHCP server / relay, assigned and free addresses),
  Internet from `…/dash` (gateway links, availability and latency of the active link).
- **Internet** (`loadSetInternet`): a table of links including the provider gateway and the data for the month, and the gateway ports with what is
  WAN and what an internal network (from `…/ports`). It is only an overview – the controller does not set port assignment, link switching by latency or speed
  measurement.

- **Firewall** (`loadSetFirewall`): zones (interface lists), the zone matrix and the site gateway rules from `firewall.analyze`
  (the same data as the Firewall tab in the device detail, taken from `…/devices/{gateway}`). A click on a cell shows the exceptions
  and the deciding rule of the zone pair, the rules have a hit count (packets). Read-only.

  Assigning a rule to zones (`firewall.Ctx`, `_side`): by interface list, a single interface, address (the zone whose
  subnet the address belongs to; an address outside the local subnets = the zone with the internet link) and address list (inventory section
  `fw_addrlists`, only non-dynamic entries). The match is either full (the rule covers the whole zone → it can decide) or
  partial (→ an exception). Exceptions are counted only for pairs to which the rule is bound by location; rules with a condition
  without a location are "general" (`general`) and shown separately. Disabled rules are shaded and can be filtered.

  Evaluation (`_kind`, `_cell`), fixes from December 2026:
  - **Jumps into custom chains** are followed. An unconditional jump for the whole zone pair = continues in the target
    chain and after `return` or its end after the jump; rules in a chain reached by a zone-bound jump are bound to that zone
    too (an unconditional drop in a "guest" chain decides only for guests). A conditional jump is an exception, including the rules
    inside that concern the pair. Replies, invalid and general rules are also looked for in chains reached by a jump for
    everything. Jump loops and depth over 8 are stopped. Rules of a custom chain have `base` (forward / input).
  - A conditional jump **without a location** (the common `jump icmp protocol=icmp`) is a general rule; only rules that
    determine a location themselves are counted into a cell from its chain – otherwise an exception would be added to every matrix cell.
  - **connection-nat-state=dstnat** is a condition (it concerns only forwarded ports) – "allow dstnat from WAN" is an exception,
    not opening the whole zone. The negation `!dstnat` at a drop stays deciding with a note.
  - **Connection states**: a rule without `new` (e.g. `established,invalid`) does not concern new connections; a negation
    (`!established,related`) expands to the other states.
  - **Interface lists with include/exclude** are expanded to their members.
  - **The zone with the internet link** is also recognized by a gateway given as an interface name (PPPoE, LTE, WireGuard); when
    it cannot be recognized at all, the list named WAN is taken.

Next steps after mockups 10 and 11 (not done yet): notifications after events, firewall editing (with a plan and automatic
revert, the generator is in `fwmatrix.py`), a VPN server.

## Direction: security and the gateway (decision, not implemented yet)

The project remains a tool for central management of MikroTiks. We address security with what central management does best –
watching that devices are configured securely – and not with our own IDS/IPS.

What we do not do and why:

- **Mirroring traffic from MikroTik to an IDS on the controller.** A copy of the traffic stops nothing (only a belated block of an address),
  all traffic cannot be sent over the internet and a sensor in every site is another machine to maintain.
- **Controlling OPNsense from the controller.** It would be a second gateway driver (firewall, NAT, VPN, DHCP, takeover twice).
  We will return to it when there is interest.

A site has a **gateway type**:

1. **MikroTik** (the current state) – the controller reads the gateway and gradually manages it.
2. **External firewall** – a foreign security gateway stands in front of the MikroTiks (IPS, it handles HA itself). The controller does not manage it.
   It keeps managing the network behind it; the `gateway` role then need not exist in the site and the parts that rely on it (Overview,
   Internet, Firewall, internet measurement) must cope with that.
3. **OPNsense read-only** – an external firewall from which we read interfaces, VLANs, addresses, DHCP and link state via its REST API
   (key + secret in `SecretBox`). We write nothing to it.

Reconciling networks with an external gateway (type 2 manually, type 3 automatically):

- **Controller → gateway:** when a network (VLAN ID, subnet, DHCP) the gateway should serve is created or changed in the controller,
  a task "set it up on the gateway" with exact values is shown. For OPNsense the task closes itself as soon as the
  controller finds the network there when reading; a difference (another subnet, a missing VLAN) is a warning.
- **Gateway → controller:** a network that is on OPNsense and not in the controller is offered for adoption – after confirmation the
  VLAN is distributed to the MikroTiks the same way as a network created in the controller.

Security on the MikroTik side (order of work):

1. **Security check** – read-only from the inventory: services reachable from WAN, accounts and default passwords, RouterOS version,
   unencrypted services, missing backups; a device and site score with fixing instructions.
2. An overview of outdated versions (we already have updates), configuration changes made outside the controller.
3. Sending events and the audit to syslog (SIEM).
4. Protection directly on the MikroTik gateway: lists of malicious addresses and countries as address lists, DNS filtering, NetFlow
   for a traffic overview. Touches the gateway → only with a test device.

## Site security check (`seccheck.py`)

Settings → Security (`loadSetSecurity`, `GET …/sites/{id}/security`). Read-only – nothing new is measured from the devices,
findings are composed from what the controller already has:

- the device configuration audit (`hardening.py`, inventory section `hardening`) – newly also UPnP, SMB and SSH settings
  (sections `upnp`, `smb`, `ssh`; a device without these menus simply does not have the section),
- the RouterOS version (`ros_versions.py`: unsupported, a known bug; section `update`: outdated against the channel –
  4 or more minor versions behind is a warning, otherwise information),
- device backups (off, failed, none, older than 8 days), time synchronization,
- customer accounts without two-factor authentication (a site finding, area `controller`).

Every finding has an area (`exposure`, `access`, `updates`, `backup`, `time`, `controller`). Device score = 100 −
deductions (critical 30, warning 10, information 2), with a critical finding at most 40. Site score = the device average −
deductions for site findings, with a critical finding at most 49. A device without a settings inventory (not managed via the API)
has no score and does not count into the average. The numbers are indicative, not a standard.

One-click fixing stays only for findings from `hardening.FIXES` (a plan with automatic revert); the others have a command
to copy.

## Traffic by client – NetFlow from the gateway (`flow.py`)

Activity → Traffic (`loadFlow`, `GET …/sites/{id}/traffic?hours=&client=`). The site gateway sends NetFlow v9 through the tunnel,
the controller composes hourly sums from the flows. The traffic content is not seen – only who with whom, protocol, port and volume.

- **The data path** is the same as for logs: the gateway sends to the concentrator's tunnel address, which translates the flows (dst-nat)
  to the controller and the source stays the gateway's tunnel IP; the flow is assigned to a device by it. The concentrator rules
  (`mtc: netflow ze zarizeni`, `mtc: netflow na controller`) are in the script from `concentrator.py` – **on an already running
  concentrator the script must be uploaded again** and UDP `flow.port` (2055) from the concentrator allowed on the controller.
- **Receiving** runs in the `mtc-syslog` service (a second UDP port next to syslog; when it cannot be opened, logs keep running).
  `flow.Parser` reads NetFlow v5, v9 and IPFIX by templates (templates per source and source id), unknown fields are skipped.
- **Enabling** per gateway (`device.flow_enabled`, `POST …/devices/{id}/flow`, the command `flow` via check-in, audit
  `device.flow`): on the gateway only a target in `/ip traffic-flow target` (recognized by address and port) and `enabled=yes
  active-flow-timeout=1m`. Foreign targets stay; when disabling, traffic-flow is turned off only when there is no other target.
- **Client and direction** (`classify`): client = the side with a non-public address. For an incoming flow the destination is the gateway's
  public address and the client is taken from the post-translation address (field 226). IPv6 clients have public addresses – there the client is the source.
  Between two internal addresses (traffic between VLANs via the gateway) the client is the one asking: a service reply
  (from a lower port to an ephemeral port ≥ 32768, or from a port < 1024) is added to its flow as downloaded data
  (`_reply`). Formerly the server's replies were counted as its attempts at new ports and reported as scanning.
  Port scanning (`flowwatch.detect`) additionally counts only ports below 32768.
- **Storage** `flow_hourly` (migration 0038): gateway × hour × client × peer × protocol × service port →
  bytes out / in, packets, flows. Written every 5 minutes; per gateway and hour at most `flow.max_rows_per_hour` (500)
  rows, the rest is summed per client into the "other" row (peer 0.0.0.0, proto 0, port 0); closed hours are
  tidied up once an hour (`compact`). Retention `flow.retention_days` (30). Safeguard `flow.max_packets_per_minute`.
- **Limitations:** the gateway sees only traffic through its CPU (not traffic switched by the chip inside a VLAN). Peer names are
  not resolved, the service is a guess from the port. Not yet verified on real RouterOS – mainly which fields the template carries
  (the post-NAT address) and whether FastTrack skews the flows.

**A fix after deployment on a real network (migration 0039):** MAC flapping and the loop suspicion count only
certain locations (`client_move.firm` – a client on an edge port). A location estimated on a shared or backbone port
(uplink, bonding, VLAN interface, link) changes by itself between inventories and produced false critical alarms.
Watched segments that are down to the same peer give one alert at the peer instead of one per segment.
Overview: a radio that holds a link between our devices does not count among the busiest APs.
At every link discovery (`wlink.discover`) a watched segment recomputes the peer's address from the current inventory –
after a DHCP address change the new one is pinged. The client card has a **Traffic** tab (`loadClientTraffic`): the chart of the port
the client is on (`…/devices/{id}/traffic`), and if the gateway collects NetFlow, also services and peers by its IP.
It also opens by a click on a client in the Overview.

## Security review (November 2026)

We went through login and sessions, endpoint permissions, customer isolation (RLS), SQL composition, RouterOS scripts,
device reporting, secrets, file uploads, page injection and process spawning. Fixed:

- **Guessing the MFA code.** Code verification had no limit and a correct password reset the failed-attempt counter – whoever knew
  the password could try the six-digit code forever. A wrong code now counts as a wrong password, the counter is reset only by
  a completed login, after five failures the account is locked for 15 minutes and pending sessions (without MFA) end. A locked
  account does not let even a correct code in. In addition a limit of 10 attempts per minute per user.
- **Tokens in the access log.** The adoption token and the site key are in the URL path (RouterOS fetch cannot do otherwise).
  Uvicorn writes them into the log as `***` (`web.app.RedactTokens`), the nginx templates do not log such requests
  (`map $request_uri $mtc_loggable`). For an already installed nginx the template must be carried over manually.
- **NetFlow receive memory.** The cap of keys in memory also applies to the "other" rows – the sender can make up client
  addresses.
- **Exporting leases to CSV.** A cell starting with `= + - @` (the hostname is sent by a client in the network) is prefixed with an apostrophe
  so the spreadsheet does not run it as a formula.
- Minor things: cleaning up the login limit dictionary, the interface name in the recommended channel plan command via `q()`,
  the client card from the Overview does not take the client list of another site.

Knowingly left (low risk, written down so it is not forgotten):

- Adding a user reveals to the customer's admin whether the e-mail already has an account in the controller (of another customer).
- `role_binding` and `app_user` are not under RLS (the login needs them); queries filter them by customer in the code.
- The device reports its serial number itself – whoever has the site key with automatic adoption can add a device.
  So the site key is a secret; it can be rotated.
- Syslog and NetFlow are UDP without authentication – in local mode anyone in the network can spoof them under the gateway's address.
- The account lock after five failures can be abused to temporarily block someone else's account (whoever knows the e-mail and gets to
  the login page, which is only reachable from the management network).

**Wi-Fi clients with CAPsMAN.** The table of connected clients is on the manager (CAPsMAN), but the client belongs to the AP whose
radio holds it. So `clients.correlate` translates the manager's interfaces via `wifidiag.iface_map`: by the interface MAC,
by the radio MAC and the CAP name (`/interface/wifi/radio` on the manager, the field `cap` = the AP identity, only when exactly
one device has it) and via `master-interface` for further SSIDs. The client then has `device` = the AP and `port` = the AP radio;
the map, the Overview (signal per AP, client counts) and the location history follow from that. The old CAPsMAN (`/caps-man`)
is not translated.

## Clients → Connection analysis (`clientview.py`)

The default view of the Clients section (`loadClientView`, `cv*` in app.js; the original table is the second tab "List").
A layout after UniFi: filters (state, wire / Wi-Fi, AP, Wi-Fi network, VLAN, vendor) → client list → a vertical
event timeline → the client's path to the internet and three charts on a shared timeline (the client, its AP, the site) →
the connection record / traffic from NetFlow.

One response `GET …/sites/{id}/client-insight?mac=&hours=` composes what we already have: `wifidiag.client_journey`
(AP lanes, signal, transitions, disconnects, findings), `infra.site_view` (the path via parent devices to the gateway),
the real radio channel (`wifi_monitor` on the AP or the CAP interface on the manager), the number of AP clients over time (from
`wifi_sample`, the manager's interfaces translated to the AP), foreign networks on the channel (`wifi_bss`) and `wanprobe.series`.
The AP radio traffic, the port traffic of a wired client and the client's NetFlow are fetched by the interface from the existing
endpoints.

Newly only the transferred volume of a Wi-Fi client is stored: `wifi_sample.tx_bytes/rx_bytes` (migration 0040) from the `bytes` field
of the registration table; `clientview.activity` computes the differences from the counters (a counter that dropped, or another radio = a new
connection).

What is missing compared to UniFi because RouterOS does not give it via the API: retransmissions (TX retries), airtime utilization,
interference, the list of APs that hear the client (the APs the client actually was on during the period are shown), and application
recognition.

**Login and two-step verification** have the look of the installation wizard (classes `.auth*` in style.css: a gradient
background, a card, a brand). The 2FA setup at the first login shows a QR, three steps and a key to copy; the code is
submitted by itself after the sixth digit. Errors are written directly into the form (`authErr`). When the QR cannot be prepared,
the reason is visible (formerly the error was silently discarded and the QR was simply missing); the SVG with the QR has fixed dimensions.

## Preparing devices before deployment (`prep.py`)

Devices → Preparation: a wizard to click through the configuration of a unit that is not in the network yet
(only the switch role today).

- **Basis**: `prep.context()` returns the site networks (from the site settings, for a site outside management
  from the VLANs found on devices), the management VLAN and a list of models – built-in ones, models of devices the
  controller knows (port names from the inventory), or a manual entry of the port count (`ether1…N`, `sfp-sfpplus1…M`).
- **Design** (`device_prep`, migration 0041, RLS by tenant): name, model, an optional serial number,
  ports (`access` / `hybrid` / `trunk` / `off`, STP edge, PoE, description), management (VLAN, native on the trunk,
  DHCP or a static address + gateway + DNS), what to do with unconfigured ports (disable / default VLAN).
  State `draft` (has a blocking error) → `ready` → `deployed`.
- **Script**: `prep.build()` converts the design into a model for `switchcfg.config_body()` – the same generator
  as taking a switch into management, no second path. Plus the enroll loop from `defaults`. Blocking errors
  (the management VLAN leads out through no port, a static address outside the network…) do not release the script.
- **Delivery**: a one-line terminal command (downloads `/enroll/{key}/prep/{id}` and resets the device
  onto the script), or an `.rsc` file for a reset with `run-after-reset` / Netinstall.
- **Pairing**: `services.register_device()` calls `prep.pair()` – by serial number, without it the only
  prepared design of the same model in the site. The design moves to
  `deployed`; approval stays manual. The pairing is in the audit `device.register`.
- **Interface**: a port diagram with selection by dragging, Ctrl+click and Shift+click (range), by keyboard Enter/space;
  a continuous check that the management VLAN leads out.
- **Delivery without a connection to the controller** is the first choice in the check step: an `.rsc` file + a command for a reset
  with `run-after-reset` (it recognizes the `flash/` directory by itself). The one-line command is only for a unit that sees the controller.
- **Spanning tree**: the design carries the mode (RSTP / MSTP) and for MSTP the region name and revision; the default is what
  prevails on the site's bridges (the inventory reads `region-name`, `region-revision`). VLANs stay in the CIST,
  mapping into MSTIs is not carried over (the wizard warns about it).
- **Management VLAN for a site outside management** (`_guess_mgmt`): the network in which the most devices have an address; an untagged
  network with the same range (the same network seen from the gateway) is left out of the menu.

## Controller errors in the interface

- An unhandled exception: `web.app.internal_error` returns `500` with `{"detail", "error_id", "kind": "internal"}` and writes
  `mtc-error <code> <method> <path without tokens>: <exception type>`; uvicorn prints the traceback right after it. The exception text
  is not put into the response (it may carry data).
- In the interface `api()` turns a 5xx and a connection outage into `fault()`: a persistent message with a Details button and a dialog
  with data to copy. An outage/restart is one message and disappears by itself at the first successful response; an internal error
  is one per action (with a repeat counter) and the user closes it.

## Closing overlay layers

One place (`layerList()` / `closeTopLayer()` in `app.js`): Esc always closes only the topmost layer in the order
dialog → port editor → client panel → device detail; every dialog has × at the top right. A click outside the window closes
only dialogs without data being typed (backup versions, channel optimization, adding a device, an error) – a form would lose
its data. A new dialog or panel is added to `layerList()`, it does not get its own Esc handling.

## Alerts: groups and muting (`alertmute.py`)

- **The bell and the Activity badge** count only what waits for a human: open alerts that are neither acknowledged
  nor muted. Acknowledged and muted ones stay visible in the list.
- **Groups**: three or more open alerts of the same kind and severity collapse into one row in the list
  (count, kind, devices) with "Acknowledge all" and "Mute kind…".
- **Muting for a time** (`alert_mute`, migration 0042, RLS): a rule kind + optionally device and subject, for 1 h to
  30 days. It is a rule, not a flag on the alert – it also applies to an alert that closes and reopens in the meantime.
  A muted alert is not sent (`notify.deliver` leaves it out already in the selection, so it takes no place in the queue) and does not count
  into "To resolve" in the overview; when it is still ongoing after the mute ends, it is sent – just like with a maintenance window.
- API: `POST …/alerts/{id}/mute {scope: alert|device|kind, hours}`, `DELETE …/alert-mutes/{id}`; audit
  `alert.mute` / `alert.unmute`.

### Preparation: deployment phases, comparison, label

- **Phases** (`stage` in the design listing): `draft` → `ready` → `fetched` (the script downloaded as a file or fetched by the
  device; `device_prep.fetched_at`, migration 0043) → `checked_in` (the device reported and was paired) → `adopted`.
- **Comparison with the design** (`prep.compare`, `GET …/prep/{id}/compare`): from the device inventory (bridge ports,
  bridge VLANs, ethernet) against the model from the design – name, disabled ports, PVID, tagged VLANs. It only shows the difference,
  it reverts nothing; later changes via the controller are legitimate.
- **Label**: a printable form of "which ports are what" (`#print-area`, `@media print`), printed by the browser.

## Display on a phone

One block `@media (max-width: 760px)` at the end of `style.css` (it must be last – older breakpoints were overridden by later
desktop rules): the header in two rows (search, bell, user / customer, Management, site), navigation
as a fixed bottom bar, side panels and the device detail across the whole screen, alerts as cards one below another,
device filters hidden (search and state remain), wide tables scroll sideways. The goal is three tasks
in the field: what is on fire, device state, approving a pending unit – not full management.

### Preparation: LACP bonds

- The design carries `bonds: [{name, ports, lacp_rate}]` (2–8 ports, a port in at most one bond). Members share
  settings – `validate` takes them from the first member (PoE stays per port). `build` replaces the members with one
  model port with `bond` (the same shape as in a switch takeover), so `switchcfg.config_body` creates
  `/interface bonding … mode=802.3ad` and puts the bond, not the members, into the bridge and the VLAN table.
- Wizard: 2+ selected ports → "Join into a LACP bond". A click on a member selects the whole bond (also via Ctrl/Shift/dragging),
  so VLANs are always set together; in the diagram members have a dashed frame and a mark L1, L2…
- Management (device detail → Ports): a click on a bond member selects the bond – all its ports are highlighted and the
  bond settings open. The port itself (description, PoE) is in the right-button menu → Edit port.
- The comparison with the design reports a bond with other members as a difference.

### Preparation: management on a VLAN interface

The script from Preparation sets up management after the MikroTik guide "Basic VLAN switching" (`mgmt.style = "vlan"` in the model for
`switchcfg.config_body`): the bridge has `pvid=1`, `frame-types=admit-only-vlan-tagged` and is **tagged** in the management VLAN,
above it is `/interface vlan` `vlan<id>-mgmt` and on that a DHCP client or a static address. The takeover into management stays
with the "bridge" style (the bridge has `pvid` = management VLAN, the address directly on the bridge). When a site with prepared switches
goes into management, the styles must be unified, otherwise the reconcile will propose reworking the management – not resolved yet.

### Preparation: IPv6

The design carries `ipv6: {mode: off|auto|static, address, gateway}`; the default is `off`. The script sets `/ipv6 settings`
(`off` → `disable-ipv6=yes`; `auto` → `forward=no accept-router-advertisements=yes`, i.e. SLAAC as an end
device; `static` → an address on the management interface `vlan<id>-mgmt` with `advertise=no`, optionally a default route, RAs are
ignored; a link-local gateway gets `%interface`). The commands go through `on-error` so an IPv6 failure does not break reporting to the
controller. It concerns only the switch itself, not IPv6 traffic between ports.

## Ports: one place, time travel, client traffic on a port

- The tab Devices → "Switch ports" is removed (it duplicated the Ports section). With it went bulk port editing across
  switches and the LACP/MLAG card; bulk editing within one device stays in the device detail → Ports.
- **Time travel** in the Ports section: a click or a drag on the timeline sets the time, `GET …/sites/{id}/ports/at?t=`
  (`porthistory.at`) returns what was different then. Port history consists of changes (`port_event`: old → new), not snapshots:
  the value at time T is the `old` of the first change after T, otherwise today's value. Clients on ports are taken from `client_session`
  and `client_move` (`timemachine.sessions_at`). Connections between managed devices and errors have no history –
  they stay today's / empty and the interface says so. The axis is now also for the whole site, not only for one device.
- **Client on a port**: the label and the port detail pass the connection place (device, port, number of clients
  on the port) to the client card, so the Traffic tab draws the traffic of its port; formerly it stayed empty.

### Ports: a sticky axis and the port's right panel

- The timeline stays in place while scrolling (`position: sticky`; because of that the `#pm-ux` card does not scroll itself, a wide table
  scrolls inside `.pm-content`). The axis has its own hide / show button, the left filter panel its own.
- Selecting a port no longer filters the table, it only highlights the row and opens the **right panel** (`#pm-side`, `pmSide()`):
  - *Settings* = the existing port editor (`loadPortEditor(port, {dev, box, embedded})`) rendered into the panel –
    the same path plan → apply with automatic revert, no new code changing devices;
  - *Statistics and journal* = the port overview, health and errors (`pmPortDetail`), clients on the port with a Traffic button,
    the port change journal over 7 days (`/devices/{id}/port-history`).
  In the past (the cursor on the axis) the panel is read-only. Esc closes the panel via `layerList()`.
- **MAC table on the port**: `porttools.site_ports` also returns `vlan` and `since` at clients (the start of the open session
  from `client_session`); the panel shows who is on the port, in which VLAN and for how long.
- **Journal with human actions**: `GET …/port-history?port=X&actions=1` mixes into the port events also what someone
  did with it via the controller (`porthistory.actions`): plans of the `ports` module that concern the port (single and bulk),
  with their state (waiting for approval / done / reverted…) and the PoE restart and port restart commands – always with the author's e-mail.

## Site map memory: devices do not jump between links

The tree in the Site map (`infra.site_infra`) used to be computed on every request only from what the devices report right now.
When one device returned neither neighbours nor a MAC table in an inventory (a REST section error, a timeout), it stopped being
a parent candidate and its children jumped one level up – without a cable moving. (Analysis: external review tikoci.)

`infra_state` (migration 0044, RLS) keeps two things for each device:

- **the last non-empty view of neighbours** (`seen`, `{port: [devices]}`): when the device sees nobody now, the map
  uses this one (up to the age `MEMORY_H` = 24 h). Missing data mean "don't know", not "nobody". The node is
  dashed in the map and the map writes it into the alerts.
- **the settled parent** (`parent`, the link ports): another parent takes effect only after it comes out `HOLD` = 3× in a row; until then
  the settled one holds (the node has `uncertain = "held"`). A real cable reconnection is thus visible in the map after roughly 15–20 min.

The memory learns only in the regular step (`timemachine.snapshot` → `site_view(..., learn_tenant=…)` → `infra.learn`),
once per 5 minutes per site; reading from the API does not change it. `site_infra` returns `_learn` (the raw view and the raw tree),
from which it learns – the raw one, not the settled one, otherwise the memory would confirm itself. The uplink overview
in the device list uses the same memory. Settling applies to the tree from the gateway (a site with a managed gateway); the view from memory
always applies.

**Topology (Map → Links)** comes from the same settled tree (`infra.topology_view`). Formerly every neighbour record
was drawn as an edge – MNDP passes through bridges, so everyone was a "neighbour" of everyone – and the interface built the skeleton from the node
with the most edges, so the picture rearranged with every thinner inventory. Now: edges between managed devices
are only the direct links from the tree, the root is determined by the server (`root`), an unmanaged neighbour hangs on a single device (the one
that sees it on a port leading neither to the parent nor to a child, the deepest in the tree).

**A faster response to a real change:**
- what comes out of today's data differently from the settled connection is visible right away as `pending` (in the Topology a dashed
  orange edge "possible new connection"), without the picture rearranging;
- a certain change is confirmed already after `HOLD_SURE` = 2 steps: the original parent has a fresh view and no longer sees the device behind the old
  port, the new parent has a fresh view too. A blind parent (without a view) does not trigger this shortcut – exactly
  the case the memory exists for.

## Foreign devices: Ubiquiti airOS read-only

A customer network is not just MikroTik. A wireless link from a NanoStation is a transparent bridge for the controller: in the map it looks
like a cable or an "unmanaged device" and we know nothing about its state. So the module `extdev.py` can **read** devices of other
vendors – it configures, restarts or updates nothing in them.

**Data source.** So far the kind `airos`: the airOS 8 web interface (login `POST /api/auth`, state `GET /status.cgi`).
SNMP on these radios does only v1, 32-bit counters and returns the link state incompletely; `status.cgi` gives both ends of the link
from one query (the `remote` block), the expected signal and the capacity. So adding one end is enough – the peer
shows up in the list by itself ("via …"). Next to it the kind `snmp` for everything else – see "Foreign devices via SNMP and templates".

**Security.**
- The device certificate is self-made. When adding, first only its fingerprint is read (`fetch_fingerprint` – it establishes TLS,
  sends nothing), a human confirms it and it is stored as `cert_fp`. The credentials go only over a connection whose
  certificate has exactly this fingerprint (`rosapi._PinnedConnection`); otherwise the query ends with an error and the device moves to
  the `error` state. A new certificate is accepted explicitly (Access → Load certificate → Save).
- The password is in `ext_device` only wrapped by `SecretBox` with the context `ext:<id>:password`; it goes neither into the audit nor the log.
- The address must be an IP address (not a name, not loopback/link-local) – the controller polls directly from its network, i.e.
  in local mode or over the customer's routed network. It does not poll through the SSTP tunnel yet.
- The airOS session is kept in the worker's memory (`_sessions`), so the controller does not log in again every minute.

**Data.** `ext_device` (0045): access, the pinned fingerprint, state `new|ok|error`, failure count, the last state in our
form (`normalize`), `link_lost` (since when the link has had no peer). `ext_sample`: the course of signal and capacity every five
minutes, 45 days. Both tables under FORCE RLS. The worker polls once a minute (`extdev.poll`).

**Reading the state.** `normalize` converts `status.cgi` to signals in dBm and capacities in kb/s. airOS gives the expected signal
per direction (dl = AP → station, ul = station → AP); `signal_expect` is always the value for what the given device hears,
so it is flipped by role. `build` (a pure function) composes links from the stored states – a link seen from both ends is
one (key `<AP MAC>-<station MAC>`) – and findings:

| code | when | severity |
|---|---|---|
| `down` | the device did not answer three times in a row | warning |
| `link_down` | a PtP link has been without a peer for 2 minutes | critical |
| `signal` | signal ≥ 6 dB worse than expected | warning |
| `channel` | two links of the site on overlapping channels | warning |
| `firmware` | different firmware at the link ends | info |
| `memory` | free memory below 15 % | info |

One or two failed polls do not remove the link from the overview (`_usable`) – the last known state is used.

**Place in the network and alerts.** The MikroTik port on which the foreign device hangs is taken from the site client overview by
its MAC addresses (`_where`). The `alert` table is bound to a managed device, so the findings are stored as alerts
`ext_<code>` at this MikroTik, otherwise at the site gateway; a site without a managed device has no alerts (the findings
are visible in the interface). Muting works as for other alerts.

**Interface.** Devices → Foreign: a list with the signal against the expected value, capacity and the MikroTik port, findings, an adding
panel (test → fingerprint confirmation → login → adding). Links: below the MikroTik links a table of foreign device
links and the link card – a diagram of where the link lies in the network, both ends, the signal course with the expected value, what to do about it
and links into airOS. Drawing into the Map and Topology see "Foreign devices in the map".

API: `GET/POST …/sites/{id}/ext`, `POST …/sites/{id}/ext/probe`, `GET …/sites/{id}/ext/links/{key}`,
`PUT/DELETE …/ext/{id}`.

## Foreign devices via SNMP and templates

The second kind of foreign device (`ext_device.kind = 'snmp'`): anything that speaks SNMP v1 or v2c – a switch with SwOS, a UPS,
a radio. What is read from it is determined not by the code but by a **template**.

**The client** (`snmp.py`) is our own, stdlib only: BER encoding, GET / GETNEXT / GETBULK over a connected UDP socket,
request-id check, a limited number of retries and rows. The response is foreign input – every length is checked and a broken packet
ends with `SnmpError`, never another exception (a test with randomly overwritten bytes). With v1 one missing OID breaks the whole
query, so it is dropped and the query is repeated. There is no SNMPv3.

**Template** (`snmptpl.py`, table `snmp_template`, migration 0046): vendor, model, **version**, optionally a sysObjectID
prefix for recognition, a "read ports" flag and at most 40 values `{label, oid, unit, scale, min, max}`.
- Templates are shared by all customers. Anyone may read them (selection when adding), only a superadmin may change them
  (System → SNMP templates); RLS enforces it in the database too (`read_all` + writing only `mtc_is_operator()`).
- A content change (ports, values, recognition) bumps the version by one; a rename does not. Every change goes into the audit
  (`snmptpl.create/update/delete`). A template used by a device cannot be deleted (FK `ON DELETE RESTRICT`).
- A device always reads by the current version of its template; the version it was last read by is in the stored state.
- The migration creates two defaults: "Generic · Ports and system (IF-MIB)" and "Ubiquiti · airMAX AC (airOS 8, SNMP v1)" –
  the second is based on a real listing of a NanoStation 5AC loco.

**Reading** (`extdev.snmp_read` → `normalize_snmp`): the system group always; with the ports flag the columns of `ifTable`
and `ifXTable` (name, description, state, speed, MAC, counters, errors), at most 128 interfaces; the template values in one
query. The traffic rate is computed from the counter difference against the previous poll: 64-bit (`ifHC*`) ones are used
when the device has them (only v2c), otherwise 32-bit with wrap compensation; after a device restart or a pause longer
than 15 minutes the rate is skipped once. A value outside the template limits gives the finding `value` → alert `ext_value`.

**Security.** With v1/v2c the community goes over the network unencrypted – the interface says so when adding and recommends a read-only
community and the management network. In the DB it is wrapped by `SecretBox` just like the airOS password and is never printed. The address
must be an IP address of the customer network (the same restriction as for airOS), default port 161.

**Interface.** Adding: kind SNMP → address, version, community, template ("Choose by device" picks it by
sysObjectID) → the test shows the name, the port count and the values the device returns by the template → adding. Device
detail: system data, values from the template, ports with speed, traffic and errors. The history of values and ports is
not stored yet.

API: `GET/POST /api/admin/snmp-templates`, `PUT/DELETE /api/admin/snmp-templates/{id}`; adding and the test go
through the same paths as airOS with `kind: "snmp"`, `snmp_version`, `template_id` and the community in `password`.

## Foreign devices in the map and topology

Foreign radios are bridges. In the tree of managed devices a link is seen only as a port behind which there is another device
and "some wired clients" – i.e. exactly what `insert_unmanaged` estimates an unmanaged switch from. So drawing
does not build a new tree, but gives a name to what is already in it.

- `extdev.placements` returns links and SNMP devices with the MikroTik port they hang on (`_where`, by MAC addresses
  in the client overview). Both radios of one link are usually seen on the same port of the parent – the child's port is an uplink
  and that is not taken as a client location – so the location of either end is enough. Without a known port nothing is drawn.
- **Map** (`infra.place_ext`, after `insert_unmanaged`): an estimated node on the given port turns into a known link
  or switch (`xt` with data, `guess = false`) and the MAC addresses of the foreign device disappear from its clients; where there is no estimate,
  the node is inserted between the parent and the child on that port; where nothing managed is behind the port, it is added as a leaf.
  The node stays of the `hub` kind, so older code can handle it too (the client path, snapshots for time travel).
- **Topology** (`infra.overlay_topology`): a node on an edge from the port where the device hangs; a neighbour the foreign
  device reported itself (LLDP/MNDP) that is the same unit (name or address) is not drawn a second time.
- Interface: a link node (≋) has a colour by its findings and the segment behind it to the next device is dotted – air; an
  SNMP device node (▤) shows the number of active ports. A click opens the link card, or Devices → Foreign.

**SwOS.** MikroTik switches with SwOS (verified on a listing from a CSS106-1G-4P-1S, SwOS 2.16) answer SNMP v1
and still return 64-bit `ifHC*` counters; so `snmp_read` always reads `ifXTable` and uses the 32-bit ones only where
there are no 64-bit ones. The default template "MikroTik · SwOS (ports)" (migration 0047) is offered by sysObjectID
`1.3.6.1.4.1.14988.2`. SwOS also returns the MAC address table per port (BRIDGE-MIB) – from it it will be possible to determine what hangs behind
which port of a foreign switch; it is not read yet.

**Unmanaged neighbours only once** (`infra.dedupe_externals`). Discovery spreads through the whole network – every switch "sees" a Ubiquiti radio on
a link between two switches on its uplink or on the port to another switch, and with the option
"Other devices" the map drew it at each of them. So the neighbour is kept only where it really is: on the edge port
where it is seen; otherwise at the deepest port going down (it lies on a link); and if it is seen only via uplinks, at the device
closest to the root. A foreign device we know and draw as a link or a node is not among the "other devices" at all.

**Discovery only in the management network.** On secured networks discovery runs only on the management VLAN interface (an interface
list with the VLAN interface on the bridge). The neighbour is then reported on "vlan93-bridge", not on a port, and so every
device in that VLAN sees it. For links between managed devices the bridge MAC address table was already used before; the same
now applies to unmanaged neighbours: if a neighbour is reported on a virtual interface, its port is traced by the MAC
in the table (`bridge_hosts`). Where the MAC is not in the table, the port stays empty and the neighbour is drawn only once
and without a port – a VLAN interface is never drawn as a port.

## Inventory: fast and slow sections, CPU load from the report

The inventory is 66 REST queries per device. On ordinary hardware they get lost, on a weak core (CRS112-8P-4S, 400 MHz)
every query is visible and five minutes between inventories are not enough for the CPU to calm down.

- The sections in `inventory.SLOW` (service settings, users, firewall, packages, scripts, DHCP options, routing… – 44 of 75) change
  only by an admin's intervention. They are read in a **full** inventory: once per `SLOW_EVERY_MIN` (60 min), at the first inventory
  and right after a configuration change via the controller (`inventory_at` NULL). In between only the 29 fast-changing sections go
  (state, ports, neighbours, MAC address table, clients, DHCP leases). The time of the last full one is `device.inventory_full_at`
  (migration 0048).
- A partial inventory overwrites only the sections it brought; errors of slow sections from the last full one stay recorded.
- Consequence: a manual change of a slow section outside the controller (e.g. a firewall rule in WinBox) is seen by the controller
  within an hour at the latest, not within five minutes.
- **CPU load** (`resource.cpu-load`) read during the inventory is skewed by the inventory itself. The device sends it
  itself every minute in its report (`last_status.cpu`, measured before sending); if the report is fresh
  (within 3 minutes), this value is stored and the original stays in `cpu-load-inventory`.

## Watching STP and MSTP consistency

Settings that must be the same on all switches of the site (`stp.consistency`): the protocol (RSTP × MSTP), for MSTP
the region name and revision, and the port cost method `port-cost-mode` (short × long, RouterOS 7.13+). A switch
with another or an empty region name is a foreign region for the others; when short and long are mixed, path costs are not
comparable and STP chooses root and blocked ports differently than the admin expects.

- `port-cost-mode` is read by a special section `bridge_cost` (slow), so an older RouterOS does not lose the whole
  `bridges` section because of an unknown field. Where the device does not report it, it does not enter the comparison.
- A mismatch is visible in Map → STP (the columns MSTP region and Cost method, the minority value highlighted) and as the alert
  `stp_protocol` / `mstp_region` / `mstp_revision` / `stp_cost_mode` at the site gateway (`stp.alerts`).
- The assignment of VLANs to MSTP instances (`/interface/bridge/msti`) is not compared yet.

**SNMP – version and number of queries.** When the device is silent, the test before adding also tries the other version (SwOS and airOS
do only v1) and returns the one the device answers to. The interface table is read by rows with several columns in one
query (`Snmp.table`) instead of column by column – for a six-port switch about ten queries instead of a hundred.

**A foreign switch by its MAC address table.** The location of a foreign switch's own MAC (`_where`) is unreliable exactly
where it matters: a switch on a shared segment "sees" every device below it on its uplink and the client
overview assigns it to one of them. So for SNMP devices BRIDGE-MIB is read too (`dot1dTpFdbPort`, SwOS has it as well):
from it `extdev.placements` composes which managed devices the switch has behind which port (`behind`). `place_ext` then
takes the port behind which the map root is as the uplink and the devices behind the other ports as its children; an estimated
"unmanaged switch" above them turns into this switch, and where there is no estimate, the switch is inserted between the parent
and the child. The node bubble shows the uplink and "what is behind which port". In Links only the MAC location is used so far.

**A link by the radio's MAC address table.** airOS returns the bridge table (`/brmacs.cgi?brmacs=y`: bridge, port, MAC) – it is read
with the same session right after the state and stored as `{MAC: [times on the cable, times on the air]}`. The same address
can be elsewhere in each bridge (VLAN), so the side of a managed device is decided by the majority across all its
MAC addresses (`extdev.placements` → `sides`). `infra._link_below`: the side with the map root is "up",
devices on the other side are behind the link; from the tables of both ends the intersection applies. `place_ext` then places the nodes from the
outer ones (more devices below them) to the inner ones, so two links in a row on one port come out in a row
and a device hangs under the link it really is behind. A link behind which, according to the table, there is nothing managed
is a leaf on the port and does not claim foreign children. Without a table the original placement by the radio MAC location stays.

## Configuration change history (`changelog.py`)

Device panel → **Changes**: who, when, from where and with which commands changed the configuration; a row expands to the commands.
It composes three sources:

- **controller / automation** – `config_plan` in the state applied, failed, reverted, waiting for confirmation; who
  approved the plan and the script that was sent. A plan without a human = automation. Nothing is stored twice.
- **outside the controller** – the device's `/system/history` (action, user, time, redo/undo commands if the version returns them),
  read at every inventory, for monitored devices too. New entries by a growing `.id`; the pointer is in the inventory section
  `history_cursor`, the history itself is not stored in the inventory. The highest `.id` lower than last time = a device restart
  (the history is only in memory) → everything is new. The first read takes only the last week. The entry time is recomputed
  by the difference against `/system/clock` (it does not depend on the time zone or a wrong clock). Entries of the same user within
  5 minutes in a row form one change. Table `config_change` (RLS, 400 days). Where the change came from (WinBox, SSH,
  address) is filled in from `device_log` if the device sends logs (lines "… changed by winbox:admin@address").
  A write by the controller service account outside a plan has the source `api` and shows as the controller; while a plan runs it is
  hidden (it is the same plan).
- **backup comparison** – the audit `device.config_changed` without `by_controller` when the history does not explain the change
  (no entry within 26 h before the backup). The name is missing, expanding it shows the backup difference.

Values of passwords and keys in commands are replaced by `***` before storing (`changelog.redact`), for plan scripts when reading.
Reverting changes and a preview with manual editing of the commands (mockup 17) are the next step.

## Resilient SNMP reading and topology memory

Small devices (SwOS, UPS, radios) answer slowly, drop queries and sometimes do not answer a wide query. So the client
(`snmp.Snmp`): repeats an unanswered query with a longer wait, inserts a short pause between queries after the first loss,
takes a damaged packet as lost, splits a multi-value query on an error (response too big, general error, incomplete
response) into smaller ones down to one value, and the whole read has a time cap. Regular reading has 3 retries, a test
from the form one.

`extdev.snmp_read` reads in parts: without the system data the device is unreachable, but the ports, the MAC address table
and the template values are each read separately. What is not read is in `failed` and `normalize_snmp` takes the last known
state for it (`partial` in the data; the port counters are discarded at that point so the next rate does not come out wrong). In the device detail
it is visible what is missing, and the statistics of the last read (queries, lost, duration).

**Topology memory** (`fdb_keep`, `extdev.remember_fdb`): the MAC address table forgets after a few minutes without traffic
and sometimes is not read whole; the map orders foreign switches and links between managed devices by it and must not
rearrange because of that. So for the MAC addresses of managed devices it keeps for 7 days where the foreign device last saw them; a new
observation overwrites an older one (a reconnected device moves right away). This applies to SNMP and airOS.

## VLAN settings check (`analysis.pvid_findings`)

On a bridge with vlan-filtering the `pvid` of each port (and of the bridge itself) is compared with the manually written rows of the table
`/interface bridge vlan`: `pvid_mismatch` (the port is untagged in a VLAN other than the one pvid points to), `pvid_tagged`
(the port is tagged in its pvid VLAN), `untagged_multiple` (untagged in several VLANs). Ports
`admit-only-vlan-tagged` and rows RouterOS added by itself do not count. The conflicts (together with `bridge_not_tagged`)
are written into the section `vlan_check` when the inventory is stored and reported by the alert `vlan_conflict` – for all adopted
devices including monitored ones; the controller fixes nothing itself. VLAN consistency between both ends of a link is not checked yet.

Site overview: **Busiest APs** counts only the traffic of radio interfaces (`wifi*`, `wlan*`, `cap*`),
**Busiest switches** half the sum of receive and transmit on wired ports (`ether*`, `sfp*`, `qsfp*`,
`combo*`) – an AP with a switch is thus in both rankings with each part of the traffic separately. Port counters are read at every
inventory (5 min) and composed into hourly averages (`interface_hourly`), from which the rankings are computed.
The finding `ingress_filtering_off` at a port `admit-only-untagged-and-priority-tagged` is only a note.

## Polling intervals and load watching (`polling.py`)

Settings → Data polling, per site: the **port traffic** interval (`site.poll_traffic_s`: 30 s to 10 min) and the **inventory** interval
(`site.poll_inventory_min`: 2 to 30 min). The default is 5 minutes for both – traffic is then read with the inventory and no
extra query is created. Where the traffic interval is shorter, the worker reads it separately (`poll_traffic`): one query to
`/interface` only with counters, the samples go to `interface_sample` like from the inventory, so charts and hourly averages
take the finer data without other changes. For that the worker checks every 5 s what is due.

Load: the duration of the last traffic read and of the ordinary inventory (`traffic_ms`, `inventory_ms`) is stored at the device and shown
together with the CPU load from the report. A device with a CPU from 90 % or with a read longer than a quarter of the
interval removes itself from the more frequent reading for 15 minutes (`traffic_slow_until`, the reason in `traffic_slow_why`) and is read
further only with the inventory; a settings change cancels the removal. A failed read is repeated only after the whole interval.

## Device and client groups (tags) (`groups.py`)

A group is only a marking for search, filtering and watching; it configures nothing by itself. Tables `grp` (name, colour,
`site_id` NULL = the whole customer, otherwise one site; `watch`) and `grp_member` (a device by id, a client by MAC;
a member can be in several groups). The name is unique case-insensitively, also across the customer and
site scope. API `/tenants/{t}/groups` (a list with members, creating also with members right away), `/groups/{id}` (edit,
delete), `/groups/{id}/members` (add, remove); everything writes the audit.

UI: the Groups field in the client and device panel – tags, suggestions of existing groups, and when none matches, creating
a new one (for the customer or only for the site) right from here. Tags in the list rows, the "Group" filter in the left panel of
Devices and Clients (including "without a group"), management in the Groups… dialog (name, colour, watch, delete).

Watching (`watch`): a client of a watched group that has not responded for 15 minutes (and was last seen less than 14 days ago)
raises the alert `group_client_offline` at the device where it was last seen, otherwise at the site gateway. A client seen freshly
in another site is not reported. Devices have their own unavailability alert.

## NetFlow – step 1: five-minute sums and a new traffic overview

The whole design is in mockups 20–22 (overview, client and conversations, detections and collection settings). Step 1 is built:

- **`flow_5min`** (migration 0053): gateway × five-minute slot × client → bytes out / in, flows. Without peer
  and service (those stay in `flow_hourly`), so the table is small; per gateway and five-minute slot at most 2000 clients,
  the rest into the 0.0.0.0 row. Kept for 48 hours (`flow.FIVE_KEEP_HOURS`), cleanup with the hourly retention.
- **`flow.site_traffic`**: a series per 5 minutes while the window does not exceed 48 h and there are data (`step` 300), otherwise hourly.
  `from`/`to` select a range – clients and the sum exactly from the five-minute sums, peers and services from the hours the range
  touches. `group` (a group id) limits traffic to the group's clients (by their addresses in the site). At the gateway
  `flows_per_s` from the last closed five-minute slot.
- **UI** (Activity → Traffic): an area chart with range selection by dragging, range 1 h, a group filter, cards who / where / what.

Next steps: destination names (the gateway DNS cache), countries and networks (DB-IP), client traffic with conversations, traffic detections
and group rules, retention and privacy settings.

## NetFlow – step 2a: destination names and the traffic of one client

- **Destination names** (`dns_seen`, migration 0054): every 5 minutes the worker reads the DNS cache of gateways with collection enabled
  (`/ip/dns/cache/all`, `worker.poll_dns_names`) and `flow.names_from_cache` composes from it address → the name the
  client asked for (the CNAME chain is traced back to the first name). Kept for 30 days since the last occurrence. Works only for
  clients that resolve via the gateway. The overview shows a shortened name (`flow.registrable`), the full one in a tooltip.
  Names are more sensitive than addresses: the API returns them only to a role with management (`names`), others see addresses as before.
  A peer from the same site is described by the client name.
- **Client traffic**: `conversations` (peer × service, volumes, when, `fresh` = a destination the client did not talk to in the previous
  week) and `baseline` (the average over the days of the previous week against the last 24 hours, the number of new destinations).
  The UI highlights when the client sent more than three times a usual day and at least 100 MB more.

Remaining: countries and networks of destinations (DB-IP), traffic detections and group rules, retention and privacy settings.

## NetFlow – step 2b: countries and networks of destinations (`geoip.py`)

Address ranges from DB-IP Lite (CC BY 4.0, the UI credits the source "IP Geolocation by DB-IP") in the tables `geo_range`
(`country` → country code, `asn` → "AS number name") and `geo_meta`; shared by all customers, written only by the
operator (RLS). The controller downloads nothing by itself: `mtc-admin geoip-import country|asn file.csv[.gz]`
loads a downloaded file, `mtc-admin geoip-download [--month YYYY-MM]` downloads both from db-ip.com and loads them – only on
an explicit command (whoever wants regularity runs it from their own timer). The import replaces the whole set in one transaction;
an unreadable file does not delete the old data. `geoip.lookup` looks up only public addresses (the greatest range start ≤ address
and a check of the end). `flow.site_traffic` adds `cc` and `asn` to the peers.

## NetFlow – step 3: traffic detections (`flowwatch.py`)

- **Scanning and password guessing** are recognized by the collector from the untrimmed batch (`flowwatch.detect`, called by `Collector._watch` when
  writing): `scan` = a client with ≥ 100 different ports and tiny attempts, `sweep` = one port on ≥ 200 addresses (except DNS,
  time, web), `brute` = ≥ 100 connections of one peer to a remote management port (SSH, Telnet, RDP, WinBox, FTP, VNC,
  SMB) per batch. Hourly sums would merge these tiny flows into the "other" row. Table `flow_finding` (RLS), a row
  per source, active for 30 minutes since the last occurrence, cleaned up after 30 days.
- **Group rule** (`grp.rule`: `none` | `no_internet`): a group client that transferred at least 1 MB to the internet within 2 hours
  (time and DNS do not count). It blocks nothing.
- **Unusual volume**: sent within 24 h more than three times a usual day (at least 3 days of data) and at least 1 GB more;
  for alerts it is recomputed once per 10 minutes.

Alerts `flow_scan` (critical), `flow_brute`, `flow_group`, `flow_volume` at the gateway; `site_traffic` returns `findings`
for the card in the traffic overview (a click switches to the client's traffic).

The thresholds and switches of the detections are site settings (`site.flow_watch`, Settings → Security → Traffic watch,
API `/sites/{id}/flow-watch`): `scan`, `scan_ports`, `sweep_peers`, `brute`, `brute_flows`, `volume`, `volume_times`,
`volume_extra_mb`; only values different from the defaults are stored (`flowwatch.DEFAULTS`, limits `LIMITS`). The collector
loads the settings with the gateways once a minute.

## NetFlow – step 4: retention, privacy and data cleanup

Settings → **Data and privacy** (per site):

- **Traffic collection** (`site.flow_conf`, API `/sites/{id}/flow-conf`, `flow.conf` / `clean_conf`): `keep_5min_hours`
  (6–168, default 48), `keep_days` (1–400, default `flow.retention_days` from the configuration), `audit_views` (default yes –
  viewing one client's traffic writes the audit `flow.view_client`), `nets` – networks with a special mode:
  `no_peers` (for clients of that network the collector replaces the peer by 0.0.0.0, the volume and service stay) or `off` (the flow is
  dropped). The collector takes the settings with the gateways once a minute; `flow.retention` deletes by the site settings.
- **Data cleanup** (`datacare.py`, API `/sites/{id}/data`, `/data/purge`): an overview of the count and age of the site's operational records
  (traffic, port samples, device logs, port events, changes outside the controller, resolved alerts, foreign device
  history) and deleting those older than a chosen number of days (0 = all). Configuration, backups and the audit cannot be deleted;
  every deletion writes the audit `site.data_purge`.

## Notification targets

They are managed in the administration: **System → Notifications** (operator only; the link "Where they are sent…" is also in Activity →
Alerts and in search). Table `notify_target` (migration 0060, policy `operator_only`), module
`notifytargets.py`: adding, editing, disabling, deleting, a test message; every change goes into the audit
(`notify_target.*`). The secret is encrypted via `SecretBox` with the context `notify_target:<id>`, it is not returned from the API
(only `has_secret`) and an empty field does not change it when editing. The target shows the state of the last sending (`status`).
API: `GET/POST /api/admin/system/notify-targets`, `PATCH/DELETE …/{id}`, `POST …/{id}/test`.

Targets from `config.toml` (`[[notify]]`) still apply and are read-only in the interface; `notify.all_targets` joins them
with the targets from the database (the worker gets the key for that). Sending is done by `notify.send`. Every target has `min_severity`, optionally
`tenants` and `language`.

| kind | what is in `secret_file` | other fields | note |
|---|---|---|---|
| `nextcloud_talk` | the bot secret | the conversation `url` | an HMAC signature in a header |
| `json` | the signing secret | `url` | body `{alert, resolved, text}`, `X-MTC-Signature` |
| `email` | the SMTP password | `url` smtps:// / smtp://, `mail_from`, `mail_to` | STARTTLS mandatory |
| `telegram` | the bot token | `chat_id`, optionally `thread_id`, `url` of an own Bot API | `sendMessage`, plain text, at most 4000 characters |
| `slack` | the whole webhook URL | – | `{"text": …}`, the characters `& < >` as entities; Mattermost and Rocket.Chat take the same format |

For Telegram and Slack the secret is part of the URL: a sending error is therefore reported only with the status and a description from the
service (`_secret_post`), the URL does not get into the log. The controller connects to these services only when
the operator sets up the target themselves. Test: `mtc-admin notify-test NAME`.

## Interface layout (mockups 24–28)

- **A left strip with labels** (icon + name, below 1100 px icons only): Overview, Map, Devices, Ports, Links, Clients,
  Traffic, Firewall | Alerts, Settings. The "Management" menu in the header disappeared.
- **Traffic** and **Alerts** were created by splitting Activity. They share one page block (`view-activity`), each
  section shows its own tabs: Traffic = Traffic + Availability, Alerts = Alerts + Timeline + Changes + Audit
  (`VIEW_DOM`, `SUBTABS.traffic` / `SUBTABS.alerts`).
- **Firewall** is its own section (`view-firewall`) with the tabs "Rules between zones" (zones, matrix and rules
  read-only) and "Overview and check" (see below). Editing (exceptions between zones, port forwarding, blocking) is
  in the plan below.
- **Settings in one place**: a side menu with the groups Site / Monitoring / Maintenance / Controller and a search.
  The former sections Sites, Users, Backups and the System cards are settings panels; operator items are visible
  only to a superadmin (`SET_SUPER`). "Alerts and notifications" combines notification targets, incident merging
  and maintenance windows. Panels without a site binding load even without a selected site (`SUB_GLOBAL`).
- **Old links keep working**: `showView("users")`, `openSub("activity", "flow")`, `openSub("settings", "fw")`
  and stored choices are converted to the new place (`VIEW_OLD`, `ACT_OLD`).
- Not yet: merging Ports and Links under Devices and one list of other devices (mockup 24) – waits for a decision.

- **Device panel (December 2026, slimmed down at the user's request):** three tabs right below the name and model –
  *Overview* (device state, a strip of ports, radios for an AP; the buttons "Ports – settings and details →" and
  "Wi-Fi settings →"), *Management* (update and backup, general data, takeover and management, modules) and *Changes*.
  Less frequent actions (timeline, backup, restart, tools, diagnostics and logs, actions from the device list) are
  in ⋯ next to the name. A click on a port in the panel opens the Ports section with this device and port (`jumpPorts`) – ports
  are configured there. Switching the section in the left menu closes the panel. Diagnostics and logs are reachable from ⋯ for now;
  they will move into their own left section for all devices with filters (mockup). The original Ports tab in the panel
  (views, table, chart, editor) is hidden – the port editor is shared with the Ports section; the rest will be removed
  once the new panel proves itself. The port strip in the panel has the same layout as the diagram in the Ports section (`pmGrid`:
  even on top, odd at the bottom, SFPs separately); tiles grow with the width (container query, `--pm-cols`).
- **Logs and diagnostics (left section, mockups 32–33):** the tabs Logs, Findings, Interfaces and VLANs, Tools for all
  devices of the site. Logs: `GET /sites/{s}/logs` (filters by device, level err/warn/info from the syslog severity,
  a topic derived from RouterOS topics and the text – login, interfaces and links, DHCP, Wi-Fi, firewall, system;
  text, `until` from the timeline, paging `before`), counts for the filters over 24 h, `axis=1` = errors and warnings
  for the unified axis. Repeated lines (the same device and text in a row) are merged in the UI, "Live" refreshes
  every 15 s, CSV export of the loaded lines, devices without logs can be turned on with one button (errors and warnings).
  Findings = the same panel as Settings → Security (it moves between sections). Interfaces and VLANs = ports with
  health ≠ ok from `/sites/{s}/ports` and the `analysis.analyze_vlan` findings of all devices (`GET /sites/{s}/diag`).
  Tools = ping and traceroute from the selected device (the same endpoint as in the panel). Device panel: ⋯ →
  Logs and diagnostics opens the section with the device preselected; "Device diagnostics" stays in the panel.
- **Unified timeline (`timeAxis`):** the map, Ports and Connection analysis have the same vertical axis with the same
  scale (24 px per hour) and without period options. Now is at the top; dragging, the wheel or a click moves into the
  past (the map and ports up to 30 days, the client analysis 7 days) and the time under the line shows the state of that time. Events are
  loaded by days (`/timeline?hours=24&back=N`), a click on the time at the top returns to now. The analysis charts extend
  themselves from 24 h to 48 h and 7 days by the axis position.
- **Clients → Connection analysis:** the filters and the client list can be hidden by a tab on the column's right edge (remembered
  in the browser). Dragging up/down along the timeline moves the time cursor (`cvCursor`): a vertical line with the time and values
  in all analysis charts, the nearest event in the record highlighted; a click on NOW cancels the cursor. The tabs for hiding
  panels have the same size everywhere (22 × 28 px). Client card → Traffic draws the same line charts (`cvChart`).
- **A client from the port table:** the MAC and IP in the port table lead into the Clients section to the client card (`jumpClient`).
  The card shows the lease state (`GET …/clients/{mac}/dhcp` → `lease`: reservation, address lists, known lists
  from the firewall and leases) and allows checking "Fix – fixed IP" and adding address lists for the firewall. Both are
  a property of the lease on the DHCP server (`leases.plan`, commit-confirm, audit as in the lease editor); RouterOS
  supports lists on a lease only for a static lease, so they do not work without "Fix".

### Combing out duplicates (mockups 34–36)

Rule: every setting has one place; elsewhere there may only be a link. Target menu
Watch / Resolve / Protect / Configure.

- **The device panel** has three tabs like UniFi: *Overview* (state, quick actions and
  "wants attention" – security findings and errors from the log over 24 h with a link),
  *Statistics and history* (uplink traffic 24 h, the latest errors from the log, backups and
  plans, change history), *Settings* (general, groups, device management, functions,
  actions). Takeover into management and exceptions are in a separate window "Device management"
  – a wizard does not belong in a side panel. The actions in Settings are the same as in ⋯,
  dangerous ones at the bottom in red.
- **Settings** contain only site things (networks, Wi-Fi, internet, backups,
  updates, logs and data, time and DNS), alerts and the controller. Moved away:
  security → Firewall (the Security tab), port profiles → a section on the page
  Settings → Networks and DHCP (they belong to networks, not to one port), adding and preparing devices → Devices → Add device,
  findings from Logs → Security. Data polling and data retention are merged in
  "Logs and data", NTP of monitored devices is a card in "Time and DNS".
- **Managed / monitored** is shown by a dot (in the list, in the panel header and on the card in the map – `controlled` at the node) at the device name (full = the controller
  configures, a ring = only reads) and by the Management filter; instead of a tag per
  device the Networks page shows only two counts with a link into Devices – hundreds of devices would be a wall.
- **Networks** are a list with editing on the right (name, VLAN, purpose, subnet, gateway, DNS). Changes
  of networks and trunk options are collected in the browser (state new / edited / to be deleted) and go to the
  devices at once via the "Apply" bar – with one `PUT /intent`, just like the former
  "Save and deploy". Discard = reload the intent from the server.

### Devices: Add and Updates (mockup 38)

Devices have the tabs List · Add · Updates · Foreign · Unmanaged; the counts on the
tabs = pending approval and devices with an available update.

- **Add** is one page: pending approval (Adopt… / Discard), three ways
  (a new unit from the box = port preparation and the default configuration by role, a running MikroTik =
  a command for the terminal, foreign devices read-only), prepared devices, default
  configuration and passwords from labels and **Found in the network** – unmanaged neighbours from the topology
  (MikroTik → a command, Ubiquiti → read-only adding). Nothing is added by itself.
- **Updates**: a summary (to update, current, different versions, the last job), a staged
  update from the edge of the network, plan and jobs. Settings → Updates keeps only the rules
  (automatically in a maintenance window, delaying a new version) with a link here.
- **Backup before the update** (on by default, also for automatic and scheduled ones): the step
  first requests a configuration backup (`backup_at = NULL`, the worker downloads it) and waits in the state
  `backup`; when it is not downloaded within 10 min or the worker records an error, the job stops and the device
  is not updated. A device with backups turned off is not backed up ("without a backup" in the job).
- The candidates show the RouterOS channel (`update.channel`); long-term is highlighted.

### A client card with information only

The client side card keeps only the client's data and settings (name, icon, groups, fixed IP,
address lists). Charts and timelines have one place as in UniFi: **Clients → Connection
analysis** (signal, roaming, AP, path to the internet, connection record and flows on a scrolling axis)
and **Traffic** with a filter on the client. The card leads to them with two buttons; the Overview, roaming and ports
open the Analysis right away. The former card tabs Traffic and Wi-Fi timeline disappeared
(the API `/wifi/journey` stays).

### Traffic: devices, ports and filters (mockup 37)

The Traffic section has a layout like Logs: filters on the left, the unified timeline next to them, in the middle
the chart, the port table and cards from flows, on the right the selected port. The options 1 h / 24 h / 7 d / 30 d
disappeared – the range is 24 h ending at the axis time (live = now), dragging in the chart selects a narrower one.

- **Port data** (`portstats.py`, `GET /sites/{s}/port-traffic`, `…/port-traffic/port`)
  come from the interface counters read with the inventory: up to 48 h from 5-min samples
  (`interface_sample`), an older range from hourly aggregates. Nothing new is stored.
- **Port role**: `wan` (DHCP client / default route / the WAN list), `uplink` (STP root
  port or a neighbour = a managed router), `infra` (a switch/router neighbour from MNDP/LLDP), `ap`,
  `client`, `none`. Download is the direction towards the connected device; for WAN and the uplink inward (rx).
- **Edges** for the chart and the sums: the gateway WAN; devices without a selected gateway by their uplink, and that
  only when their parent device is not selected too – traffic through two switches is thus
  not counted twice. The series is the average of the slot from bytes (a sum of peaks would lie).
- **Device selection** goes to the server (ports and flows); port type, VLAN, state and direction filter
  the table in the browser. Flows (`/traffic?dev=`) are filtered to the clients of the selected devices
  while the gateway is not in the selection (everything goes through it).
- **Who loads the port**: clients seen on the port in the range, the volume from the gateway's `flow_5min` by
  IP; without flow collection only a list of clients.
- **Busy port** (`portstats.util_rows`, alert `port_util_high`): a port continuously above
  `port_util_pct` % of the link speed (the average of each 5-min sample) for longer than `port_util_min`
  minutes. The thresholds are in the site Traffic watch (`site.flow_watch`, default 80 % / 10 min),
  recomputed for alerts at most once per 2 minutes. Works even without flow collection.
- **Traffic detections** have one place: Firewall → Security (`GET /flow-findings`);
  Traffic shows only a count with a link. The port table columns can be hidden (remembered by the browser).

## Firewall: editing rules between zones (managed gateway)

Only on a gateway the controller manages (taken over in the Gateway role); elsewhere the matrix stays read-only.
API `GET/PUT /tenants/{t}/sites/{s}/zone-policy`, in the interface Firewall → Rules between zones → "Who may go where"
(the cell dialog after mockup 26).

- **Storage**: cell edits are in the gateway settings (`site_policy gateway`, key `policy`: `"SRC>DST"` →
  `{action, exceptions[{src, dst, service, note}]}`); the WAN/DHCP form does not delete them. A cell without an edit has the default
  state (`gwcfg.default_policies`: every zone to the internet, MGMT and LAN also to the other zones, the rest denied).
  Cells from the WAN zone are not set in the matrix – connections from the internet go via port forwarding.
- **On the gateway** (`fwmatrix.pair_lines`): a cell without exceptions = one rule in `forward` (a denied one without exceptions
  has none – the default deny applies). A cell with exceptions = a `jump` in `forward` (by the interface lists of both zones) into
  its own chain `mtc-SRC-DST`; in it the exceptions with the opposite action in the order from the interface and at the end the cell's default action
  – the chain always decides by itself, `return` is not used. Each direction has its own chain. The chains come after
  the forward default deny (they do not change the order in forward). The exception note stays only in the controller.
- **Exception services**: presets (`SERVICE_PRESETS`: web, print, DNS, NTP, SSH, RDP, SMB, mail, ICMP, anything) or
  custom `tcp:8080`, `udp:5000-5100`. From / to = an IPv4 address or network, empty = the whole zone. An exception without
  a condition is refused (that is a change of the default action).
- **Deployment**: saving writes the audit `firewall.zone_cell` (before / after) and right away starts the gateway reconcile (`autoapply`) –
  a plan with automatic revert (`CONFIRM_MINUTES`), a technician without the right to approve creates only a plan for approval.
  `preview` returns the changes, commands and revert without saving.
- **Reconcile** (`gwcfg.reconcile`): a pair is compared by its signature (`pair_signature` from the model against
  `rows_signature` from the inventory – the rule in forward + the chain rules in order). Only an action change without chains =
  `set action=`; otherwise the whole pair is replaced (the old rule and chain gone, a new chain, a jump before the default
  deny). The revert restores the original rules from the inventory in the original order. Manual rules in an `mtc-…` chain without
  the comment `mtc-fw:` are deleted on replacement and the revert does not restore them.
- **Read-back check**: the zone matrix from `firewall.analyze` (jumps are followed) shows the same after deployment – the test
  `test_zone_exceptions_render_and_read_back`.
- **Not verified on a real gateway** – try only on a test MikroTik.
- Compared to mockup 26 still missing: a queue of several changes at once ("Add to changes"), choosing the target from the list of clients
  and devices, the number of dropped attempts within 24 h.

## Firewall: overview and check (`fwcheck.py`)

It only reads from the gateway inventory (`fwcheck.SECTIONS`); it sends nothing to the device and changes nothing, so it writes no audit.
API `GET /tenants/{t}/devices/{id}/fwcheck` (findings) and `POST` at the same path (connection test).

- **Findings** (`check`): a gateway service open from the internet, a port forward open to the whole internet,
  risky ports (`RISKY`), allowed forwarding or input from WAN without restriction, a missing allow of established connections,
  missing dropping of invalid ones, missing zones, a rule shadowed by an earlier one, a rule without traffic, rules outside
  controller management. Every finding carries the rule number; the interface jumps to it and highlights it.
- **What is visible from the internet** (`_exposed`): port forwards and gateway services reachable from WAN, with the target
  and the source restriction.
- **The "would it pass?" test** (`trace`): goes through the rules in the order RouterOS reads them (dst-nat, then `forward`
  or `input`, jumps into custom chains), and returns the result, the deciding rule and the steps. A condition that cannot be evaluated
  from the inventory (connection state, an address list filled at runtime, layer7…) is marked as "maybe"
  and the result is then not certain – it says so explicitly, it does not guess.
- **Limits:** rule counters are since the last gateway boot, so "without traffic" is reported only after 7 days
  of uptime (`uptime_days`). The firewall is a slow inventory section – a manual change in WinBox shows only after the next
  read. The test is a model, not a measurement: it sends no packet.
- Compared to mockup 28 still missing: hits within 24 hours, "Take over" manual rules and the raw RouterOS rule listing.

## Gateway links and routing (`wanconf.py`)

Step 1 of the backup link: read-only from the gateway inventory, nothing is sent to the device. API
`GET /tenants/{t}/sites/{s}/wan`, shown in Settings → Internet ("How the gateway selects a link").

- **New inventory sections**: `routes_static` (static routes – `?dynamic=false`, connected networks and BGP are not read),
  `routing_tables`, `routing_rules`, `fw_mangle`, `pppoe_client`, `dhcp_client_tables` / `pppoe_client_tables`
  (`default-route-tables` separately – older v7 do not know the field), `netwatch`; `routes_default` additionally `check-gateway`,
  `scope`, `target-scope`, `dns` additionally `dynamic-servers`. Routing and mangle are slow sections (`SLOW`, once per
  hour), Netwatch and link state are read at every inventory.
- **Netwatch scripts are not stored** – they may contain a token or a password. When reading, `inventory._netwatch_scripts`
  replaces them with a list of what they concern (`route`, `flush`, `interface`, `firewall`, `notify`, `log`, `script`).
- **Links**: the interface of a default route (in any table), a DHCP client with a default route, a PPPoE client, a member of the WAN interface
  list. The route interface from `immediate-gw`, interface names in `gateway`, connected networks or recursively via
  a static route to the gateway (recursive monitoring via a remote target).
- **Selection method** (`mode`): `single`, `failover` (different distances), `balance` (equal distance or PCC),
  `none`. Link **monitoring**: `recursive` (a remote target with check-gateway), `netwatch` (a probe held on the link whose
  script switches), `gateway` (check-gateway only to the provider gateway), `link` (only the interface state).
- **A probe is held on the link** when it has a `src-address` from the link, a target in a connected network, a /32 route via the link or
  a routing rule by target. Otherwise it measures via whichever link is currently active – after a failover the main link would
  "heal" by itself.
- **Who goes where** (`policies`): routing rules and `mark-routing` marks → table → the order of links in it
  and what happens on an outage (`lookup` = the main table, `lookup-only-in-table` = only the backup in the table). A mark
  from mangle takes precedence in v7 over the rules and connected networks; without a `lookup-only-in-table` rule by the mark
  traffic falls into the main table.
- **Findings**: a backup without internet monitoring, monitoring only the provider gateway, a probe switches but is not held on the
  link, a link without masquerade, load balancing, a table missing / without fib / without a default route / without a backup, traffic
  from a table to internal networks leaving to the internet, FastTrack bypassing mangle marks, forwarded ports on an
  inactive link without a connection mark (replies leave via the active link), DNS only from one provider, the probe target
  is the router's DNS, a link out of service.
- **To avoid false findings**: a probe to a target in an internal network (server, printer) is not taken as link monitoring;
  a mark only for listed destinations (`dst-address-list`) does not concern internal networks; a single link with a non-public address
  without masquerade is only a warning (it may be routed, the provider's router does NAT).
- **Limits**: dynamic routes except the default ones are not read; an interface behind a VLAN/bond is shown by the interface name; IPv6
  not yet. Verified only by tests over sample configurations, **not on a real gateway with two links**.

## Multiple links by scenario (`wanscen.py`, mockups 41–43)

Settings → Internet below the analysis "How the gateway selects a link". So far the scenarios **A** (main + backup, 2–3 links
in order), **B** (load balancing, 2–4 links with weights + 1 backup) and **C** (networks by link, with the option
"another link / wait"); plus servers with a fixed link (replies via the same link, outgoing ports only via the fixed one,
on an outage wait / another link). D–G from mockup 41 will come later – they are not in the UI.

- The scenario configuration is in `site_policy` (module `wan`, RLS like other policies): `config` + `original`
  (the state of DHCP/PPPoE clients and DNS before the first deployment – the revert goes from it). No new table.
- **The gateway decides by itself**: tables `mtc-wanN` (the link's default route, the others below it as backup; `mtc-wanNs`
  without backup for "wait"), in the main table the links by order. Netwatch ICMP to targets reserved for the link
  (a /32 route via the link + blackhole 250 – the probe never measures via another link), the script `mtc-wan` from the scheduler
  every 10 s: a link with all probes down → disables the routes `mtc-wan wanN dflt`, drops connections translated to its
  address and with the link's mark, log `mtc-wan: wanN down`; back after `back` of answering (`up`). State = disabled routes,
  survives a restart. The link's DHCP client: `add-default-route=no` + a script that changes the gateway of the `mtc-wan` routes.
- B and servers: a connection mark by the incoming link, PCC (`src-address` / `both-addresses-and-ports`) with weights
  only for networks in the balancing, a routing mark only outward from internal networks (not to the gateway's addresses); FastTrack skips
  marked connections (a rule before fasttrack). C: rules `src → the link table`, internal targets in main.
- Blockers (the controller overwrites nothing): own mangle with marks/PCC, own rules and routes in other
  tables, Netwatch probes with scripts, an own DHCP client script, RouterOS < 7.12. Manual default routes
  in main are disabled with the comment `mtc-wan-off …`, the revert enables them.
- A change = a `wan` plan (MANAGE, approval, commit-confirm 5 min). The deployment revert = cleaning up everything `mtc-wan`;
  removing the scenario is a plan whose revert deploys the scenario again. "Try failover" = a plan without revert that
  disables the link as in an outage – the script itself brings it back once the probes keep answering.
- The DHCP client script is not stored in the inventory (only `has_script` / `mtc_script`).
- Extras D–G (for A, B and C, in the configuration `saver`, `inbound`, `services`, `vpn`):
  - **D economical backup**: only selected networks via the backup link (a forward filter `reject` of new connections of the others
    on the backup's `out-interface`, the list `mtc-wan-saver`), optionally a queue `mtc-wan-saver` with a limit and an exception
    from FastTrack. Gateway traffic (management, the tunnel to the controller) is not limited. A monthly data limit not yet.
  - **E inbound via another link**: dstnat on the link (`mtc-wan prichozi`), the reply via the same link thanks to the input mark.
    It warns about a non-public link address (CGNAT); hairpin NAT not yet.
  - **F services by link**: lists `mtc-wan-fN` (addresses, subnets, domains – resolved by the gateway) → the link's connection mark
    (without backup = a strict table). With C the marks take precedence over the network rules (`mtc-wan znacka`).
  - **G VPN over both links**: 2–3 existing WireGuard tunnels (inventory `wg` – only name and port, no keys);
    tunnel transport only via its link (output mangle by `src-port` = listen-port → the link's strict table),
    routes to the headquarters via the tunnels by order (`mtc-wan vpnN dflt`), a probe to the far end of the tunnel, switched by the same
    `mtc-wan` script. The headquarters networks are in `mtc-wan-lan` (not split into the internet). The controller does not configure the headquarters.
- **Not verified on a real gateway with multiple links** (LTE as the route gateway, the behaviour of a routing mark without a route
  in a strict table, `:timestamp`, performance without FastTrack). Try only on a test MikroTik. Verification
  in the configuration after a change (planverify) does not exist for `wan` yet.

## VPN for clients – WireGuard (`vpn.py`, mockup 44)

Settings → VPN, only on a managed gateway (the controller manages its firewall). Migration 0066: `vpn_server`,
`vpn_client` (RLS + FORCE, check 32).

- **Server** = the interface `wg-<abbr>` with its own port, an address pool (non-public /16–/29, without overlap with the site
  networks and other servers), MTU, DNS and a connect address (DDNS / public IP – the controller does not connect there).
  The server name = the firewall zone `VPN-<ABBR>`. Servers are part of the gateway model (`gwcfg`): interface (the server key
  is created on the gateway – `private-key` is never read, the `wg` inventory has only the public key), the address `.1` from the pool, zone
  member, input rule `mtc-fw: wireguard wg-…` (UDP port), MSS adjustment `mtc-fw: mss wg-…`, optionally the pool into
  `mtc-admin` (gateway management). A VPN zone has no traffic inside the zone (clients do not see each other); default matrix: to the
  internet yes, to internal zones no. A server can be removed only without clients; the reconcile then cleans up the interface, peers,
  address lists and rules (the revert restores the interface with a new key – clients would need a new configuration).
- **Client** = a peer with a public key, PSK and a /32 address from the pool; comment `mtc-vpn <id>`. Automatically in the address
  lists `wg-<server>-<client>` and `wg-<server>`. Exceptions in the zone matrix support the source/destination `list:<name>`
  (`src-address-list` / `dst-address-list`) – a rule for one client or the whole server.
- **Keys**: the private key and the PSK are created in the browser (`static/wgkit.js`: X25519 after TweetNaCl, QR after qr.py up to
  version 17). The controller gets the public key and the PSK; the PSK is in the DB only encrypted (`SecretBox`, context
  `vpn_client:<id>:psk`) and the plan script has the token `__MTC_WGPSK_<id>__`, substituted only on delivery to the gateway
  (`services`, module `vpn`). The PSK of a removed client is deleted after a day (until then for reverting the removal).
  The controller cannot show the configuration again – a lost one = a new client.
- **Networks in the client configuration** (AllowedIPs) = exactly where it may go by the matrix (default state + edits + exceptions for the
  client / server / pool) plus the pool; "all traffic" = 0.0.0.0/0. Stored with the client; when the matrix or networks
  change, the overview shows "outdated configuration" (a new one = a new key).
- **Validity**: a scheduler on the gateway (`mtc-vpn-<id>`) disables the peer at the date by itself, even without the controller.
- **Removing** one client or all of a person's devices = one plan (MANAGE, safeguard); the revert restores them.
- **State** from the inventory `wg_peers` (without the PSK): last handshake, from where (current-endpoint), transfer.
- **Gateway services per server**: the gateway's DNS and time (input UDP 53/123, TCP 53 from the zone), pinging the gateway (a deny before
  `mtc-fw: input ICMP`), management (the pool into `mtc-admin`). VPN zones do not have the general service rules from `_zone_rules`.
  VPN traffic is excluded from FastTrack (`mtc-fw: bez fasttrack wg-…`) so the client rate limit (queue) applies.
- **Client rate limit** = a `/queue simple` on its /32; **usual time** (days, from–to): with the option "do not let through" a jump
  in forward (before FastTrack) into the chain `mtc-vpn-h-<id>` – within the time `return`, otherwise `drop`; without the option only
  an "outside the time" suspicion. Editing a client replaces only the extras (scheduler, queue, chain), the peer stays.
- **One-time link** (migration 0067, `vpn_invite`): the link `https://<checkin>/vpn/i/<token>` is valid for 24 h and once,
  plus a 6-digit verification code (the admin tells it by another channel). The DB has only hashes of the token and the code. The page is on the
  **check-in hostname** (from the internet – a new public path `/vpn/`: nginx without an access log, a stricter limit,
  application: CSP `default-src 'none'`, only `invite.html`, `invite.js`, `wgkit.js`). The key and the PSK are created in the employee's
  browser; a wrong code is counted (the record is committed before the error), 5× = the link is invalid. The plan is approved by the invitation's author
  (the invitation = their consent). The page language by the browser (`Accept-Language`, the first language the controller
  supports, otherwise English): the server embeds only the page texts as `<script type="application/json">` (the CSP does not run it),
  `invite.js` translates the page text; server errors are translated the same way.
- **A new configuration** (outdated, lost): a client with `replaces` (by link or on the spot) – the old client is removed by itself
  once the new one first connects, at most after 7 days (`vpnwatch`, a plan without a user). In bulk "Send to all outdated".
- **Connection history** (`vpn_session`, 90 days, then deleted – location data, GDPR): from the inventory `wg_peers`
  (a handshake younger than 3 min = connected; a new connection = another address or a 10-min gap), country and AS from geoip.
- **Abuse watching** (`vpnwatch`, every worker tick): two places at once (several addresses within 10 min in the history, or
  the gateway log `mtc-vpn: dve mista` from the script `mtc-vpn-watch` – every 30 s it compares the peer addresses, 6 changes within 10 min =
  a suspicion and for a server with the reaction "disable" the gateway disables the key by itself), a new country, a key unused for 60+ days and from elsewhere, outside
  the usual time, traffic detections (`flow_finding`) from the client's address. Suspicion = alert `vpn_misuse`, the server reaction
  "disable" = a plan to disable the key; "Checked" closes the suspicion, "Enable again" turns the key on. The script on the gateway
  has a fingerprint of its source in the comment – the reconcile overwrites it when the server reactions change.
- **Alerts**: suspicion (24 h), validity ends within 3 days, a client not connected for 90 days, the pool 90 % full, a server
  with clients without a connection for 7 days. WireGuard cannot tell a copy from the original – when the original is not running, the copy looks like it.
  Not verified on a real gateway.
- **Connect address** (mockup 46, migration 0068 `vpn_server.endpoint_mode`): DDNS via the gateway's IP Cloud / an own
  DNS name / a public IPv4. With DDNS the gateway reconcile turns on `/ip cloud set ddns-enabled=yes` (revert = the original state, the change
  in the preview says that the gateway then talks to cloud.mikrotik.com); the controller takes the name for the client configuration from the inventory
  (`cloud`: ddns-enabled, dns-name, public-address, status). Only the admin turns it off (a button, only when no
  server uses IP Cloud) – the cloud may have been running on the gateway before. A public address by the cloud that is not on the gateway =
  NAT in front of the gateway (CGNAT / the provider's router).
- **External port test** (only on the button, at most once per 20 s, audit `vpn.port_test`): the controller sends 3 UDP packets to each
  gateway address and reads the `packets` counter of the rule `mtc-fw: wireguard wg-…` via REST. Targets are only gateway addresses
  (the links' public addresses from the inventory, the public address by IP Cloud, the connect address if it is one of them) –
  a name that points elsewhere is only reported, the controller sends nothing there. Links in CGNAT (100.64/10) are not tested.
  When the controller would send from the site network (a source address in the site networks), the result is marked as
  worthless. The counter also counts the traffic of real clients – "arrived" is capped at 3.
- **Client e-mail and an invitation by e-mail**: `vpn_client.email`, the link goes via an e-mail notification target (the server
  can set `mail_via`, otherwise the first). The verification code is never in the e-mail – the admin sees it and tells it another way.
  The sending result at the invitation (`mailed_at`, `mail_error`), audit `vpn.invite_mail`, an error = alert `vpn_mail`.
- **Regular key rotation** (a client option, off by default, 30–730 days, needs an e-mail): `vpn.rotate_due`
  (the `vpnwatch` tick) creates an invitation with `replaces` (valid 72 h) and sends it by e-mail; at the earliest 7 days after the previous one.
  The code of such an invitation is encrypted (SecretBox, context bound to the invitation) and the admin sees it with the button
  "Show code" (audit `vpn.invite_code_show`, alert `vpn_rotate`). The old key goes away once the client connects with the new one.
  Not verified on a real gateway nor with a live SMTP.
- **The VPN tile in the site overview** (`dash.vpn_tile`): connected now (handshake within 3 min) per server, suspicions
  (24 h) and expiring validity; click → Settings → VPN. A site without a VPN server has no tile.
- **Traffic → VPN**: the connection history in a period (at most 92 days, the data are kept for 90) with a server and client filter;
  "Download CSV" = history / audit of VPN changes (`audit_log` with `vpn.*` for the site) / both. The browser composes the CSV
  from the response of `POST …/vpn/export`, which is recorded in the audit (`vpn.export`: who, period, filter, row count) –
  "from where" is location data.

## Point-to-multipoint wireless link (PtMP) (`ptmp.py`, mockup 50, migration 0069)

Radio = `ref` (`ext:<uuid>` a foreign airOS device, `dev:<uuid>:<interface>` a MikroTik radio). `wradio` = the mode chosen
by the admin (auto / ptp / ptmp_ap / ptmp_sta / wifi, for a client its AP, after how many minutes to report a dropped client),
`wstation` = transmitter clients: seen (airOS every poll in `extdev._store`, MikroTik the step `wlink.discover`) or
assigned manually from the list of the site's radios. Auto mode: an airOS AP with several stations or in ap-ptmp, a MikroTik interface
with two or more links with managed clients (wlink). The chosen mode takes precedence.

- Channels of foreign links (`extdev.build`) are compared per transmitter – the clients of one AP no longer "interfere".
- Map and Topology (`extdev.placements`, `infra.place_ext`, `overlay_topology`): a PtMP transmitter = one node
  (`xt.ptmp`), below it the clients (`xt.type = "sta"`) and behind a client the managed devices from its MAC address table.
- Alerts `ptmp_lost` (a transmitter client is not connected now and was last seen more than `lost_min` ago;
  a MikroTik client at a MikroTik transmitter is still watched by wlink) and `ptmp_wrong_ap` (a client with a chosen AP is at another one).
- Link radios (`ptmp.backbone`: the wlink sides + the chosen ptp / ptmp_ap / ptmp_sta, `wifi` returns them back) are not
  in the Wi-Fi channel plan, the optimization (rfopt) or CAPsMAN – retuning would bring the links down.

Not verified on a real PtMP (mainly how airOS in ap-ptmp reports several stations and the registration of a MikroTik as a transmitter).

## WireGuard between sites (`s2s.py`, mockup 48, migration 0070)

A link between two managed gateways (table `s2s_link`, RLS, check 35), one or two paths. Path = the tunnel
`s2s-<slug>-a|b` on both gateways, a /30 network from 10.255.0.0/16 (side A .1, B .2). The link is in the gateway model under
the key `s2s` (None = a model without links, the reconcile leaves them alone) and in the reconcile (`s2s.reconcile`) after the VPN servers.

- **Keys** are created on the gateways when the interface is created. The controller reads only the peer's public key from the inventory,
  the peer is added at the next reconcile (the connection comes up after the second deployment). There is no PSK in the first version.
- **The peer address per path**: DDNS (the name from the peer's IP Cloud inventory; the reconcile turns IP Cloud on as with
  VPN servers), a DNS name, an IP, or none – a side behind CGNAT only calls out (keepalive forced at 25 s).
  The script `mtc-s2s-watch` (30 s) resolves the name and on a change rewrites `endpoint-address` by itself; if the path has
  a chosen link and the gateway has a link scenario deployed, it keeps a `/routing rule` dst /32 → `mtc-wanNs`.
- **The peer** has a fingerprint in the comment (key, networks, address, port, keepalive) – on a change it is reconfigured whole.
- **Routes** to the peer's networks (site networks from IPAM) per path, distance 1/2; a `blackhole` 254
  as a safeguard so internal traffic does not leak to the internet when both paths are down.
- **Monitoring**: fast = the script `mtc-s2s` (scheduler every `probe_s`) pings the peer in the tunnel, after `loss`
  consecutive losses it disables the path's routes, enables them after `back_s` of answering; standard = `check-gateway=ping`.
- **Firewall**: zone `S2S-<SLUG>` (the tunnel interfaces; access is controlled by the zone matrix), input to the tunnel port
  (`mtc-fw: s2s <iface>`), a NAT exception `place-before=0` (`s2s-local-<slug>` → `s2s-<slug>`), MSS clamp on the
  zone. The address lists `s2s-<slug>`, `s2s-local-<slug>`, `s2s-all` are replaced whole when the networks change.
- **Alerts** `s2s_down` (no path with a handshake within 3 min) and `s2s_backup` (traffic over the backup path).
- The ports of a link and a VPN server on one gateway are checked against each other.
- **Known limitations**: a side that only receives (the peer behind CGNAT) and has several links answers by the default
  route – the receiving link cannot be chosen. A removed S2S-… zone stays empty on the gateway. Not verified on
  real gateways: `:resolve` and rewriting the endpoint, `/ping` in the script every 1 s, `blackhole=yes`, the order of
  NAT `place-before=0` next to dynamic rules.

## IPsec to third-party peers (`ipsec.py`, mockup 49, migration 0072)

One section for all IPsec tunnels of the site's managed gateway to third-party routers, firewalls and clouds (table
`ipsec_tunnel`, RLS, check 37). The gateway model has the key `ipsec` (None = a model without tunnels, the reconcile leaves them
alone); `ipsec.reconcile` runs after the VPN servers and IPv6. For MikroTik ↔ MikroTik the UI points to WireGuard (above).

- **Objects**: IKE profile, ESP proposal, peer, identity and one policy per network pair, all `mtc-ipsec-<slug>`, comment
  `mtc-ipsec <slug>`. IKEv2, IKEv1 main / aggressive; passive = only the peer initiates. The peer comment carries a fingerprint
  of the whole tunnel; on a difference (or a missing policy) the tunnel objects are removed and created again. The revert
  of such a change only removes the new objects – the tunnel waits for the next reconcile (management goes through the
  controller tunnel, which a policy may not touch: peer networks must not overlap the controller pool and address, the site
  networks, VPN pools, WireGuard link networks or other tunnels; at most /8).
- **Choices** exactly as RouterOS v7 offers them: phase 1 only AES-CBC / 3DES / DES, one hash, PRF, DH incl. x25519;
  phase 2 GCM / ChaCha20 / CBC / CTR…, an AEAD-only proposal gets `auth-algorithms=""`, PFS without x25519. Presets
  (modern, compatible, Azure, AWS, Fortigate, Cisco ASA) only fill the fields – vendor defaults to be checked with the peer.
  Weak choices (DES, 3DES, MD5, SHA-1, MODP768/1024, Blowfish) and the aggressive mode with a PSK need `allow_weak`; the tunnel
  then carries a warning.
- **Secrets**: the PSK (generated 32 characters or the peer's) and the XAuth password only via `SecretBox` (context
  `ipsec_tunnel:<id>:psk|xauth`). The plan holds the tokens `__MTC_IPSEC_PSK|XAUTH_<id>__`; `services` substitutes them
  only on delivery (`ipsec.fill_secrets`). The API returns the PSK once – after it was generated or changed.
- **Certificates**: the CA `mtc-ipsec-ca` and the tunnel certificate `mtc-ipsec-<slug>-g<N>` are created and signed on the
  gateway (keys never leave it); renewal = a new generation N, the old certificate is removed after the identity switched.
  The peer CA (public PEM, never a private key, CA:TRUE) is in the DB and is imported as trusted (`/file add contents=` +
  `/certificate import name= trusted=yes`). Our CA for the peer: `GET …/ipsec/ca` exports it from the gateway on demand.
- **Network pairs** → policies; a pair may be translated (netmap, our network shown under an alias from 10.99.0.0/16 or a given one,
  same mask): srcnat netmap above the NAT exemption, dstnat netmap back, the policy uses the alias.
- **Firewall**: NAT exemption per untranslated pair `place-before=0`; `mtc-fw: ipsec <slug>` – input UDP 500/4500 and ESP
  only from the address list `ipsec-<slug>-peer` (the address or the name – RouterOS resolves it), forward accept with
  `ipsec-policy=in|out,ipsec` between `ipsec-<slug>-remote` and `-local` before FastTrack; optional MSS clamp 1360.
- **State and alerts**: the inventory reads `/ip/ipsec/peer` (+ `current-address` separately), `/policy` (`ph2-state`),
  `/active-peers` and `/certificate` – never `installed-sa` (it lists keys; `auth-key` / `enc-key` are also in the scrub list).
  `ipsec_down` (critical when no pair runs, warning when only some), `ipsec_cert` (our certificate or the peer CA within
  30 days). The reason of a failure is guessed from the gateway syslog (`device_log`, topic ipsec, 2 h): proposal, authentication,
  ID, certificate, traffic selectors, no answer.
- **Not verified** on a real gateway or against a third-party router: `/file add contents=` and `/certificate import name=`
  (the command check against the device dictionary stops the plan if the version lacks them), the export of our CA via REST,
  the exact strings in the IPsec log, the presets against real Azure / AWS / Fortigate / Cisco ASA defaults. Not built from the
  mockup: GRE / IPIP over IPsec (route-based) and the IKE fragmentation switch (not in the RouterOS v7 profile).

## Checking commands against the console dictionary (`cmdcheck.py`, migration 0071)

Before every plan is approved (`plans.approve_plan` → `cmdcheck.gate`) and on the "Check commands" button
in the plan preview, the script and the revert script are split into commands (blocks `{ … }` recursively, strings and `[ … ]`
as one word). A command starting with `/` is walked through the device's `/console/inspect request=child` tree: path
(dir/path) → command (cmd) → parameter names (arg). The tree is read only for the paths used and stored in `console_dict`
per device and RouterOS version (RLS, check 36). The result is at the plan in `config_plan.cmd_check`.

- Mode (Settings → System state, `system_setting` `cmdcheck`, operator only): `block` (default) an error
  stops the approval – the audit `plan.check_failed` is written before the exception; `warn` only stores it; `off`.
- It does not check values, `[find where …]`, string contents (`source=`), relative commands or the intent.
- Without a dictionary (the device does not answer, nothing in the cache) the plan passes as "not checked".
- The source is only the device itself – ready-made listings (tikoci/restraml) are not downloaded.
- Not verified on a real device: the shape of the REST `/console/inspect` response and the `mtc-ctl` account's permission for it.

## IPv6 on the WAN of a managed gateway (`ipv6gw.py`)

The gateway settings have the key `ipv6` (`mode` off / pd / static); without the key the controller does not manage IPv6 on the gateway (older
gateways, until the settings are saved). Networks have `dhcp[vid].ipv6` (on by default). Form: device → Management →
gateway, the IPv6 block and an IPv6 column at the networks; the WAN stays locked, IPv6 can be changed in operation.

- **pd**: `/ipv6 dhcp-client` on the link interface (PPPoE / VLAN / port), `request=prefix` (optionally the address too),
  pool `mtc-v6` per /64; on an ethernet link `accept-router-advertisements=yes` (the default route from RA).
- **static**: the link address, `::/0` via the provider gateway (link-local with `%interface`), a pool from the assigned prefix
  (/48–/64; more networks than /64s in the prefix = a blocker).
- Networks: `::1/64 from-pool=mtc-v6 advertise=yes` (SLAAC), `nd` default `advertise-dns=yes`.
- IPv6 firewall `fwmatrix.v6_lines` (in the bootstrap too): the router only ICMPv6, DHCPv6 client, DNS/NTP from internal zones,
  otherwise deny (management IPv4 only); forward by the zone matrix actions without exceptions (those have IPv4 addresses), inside a zone
  allowed, nothing from WAN. The reconcile compares the order of the `mtc-fw: v6 …` comments and on a difference replaces the whole set.
- Inventory: `ipsix_dhcp_client`, `ipsix_addresses` (fast), `ipsix_pools`, `ipsix_routes`, `ipsix_settings`,
  `ipsix_nd`, `ipsix_fw_filter` (slow).
- Not verified on a real device and with Czech providers (PD over PPPoE, `add-default-route` of the DHCPv6 client).
  Port forwarding and VPN for IPv6 are not there.

## Static DNS records and the DNS check in networks (`dnsrec.py`, mockup 47)

Settings → Time and DNS (for a site with a managed gateway). A / CNAME records are in `site_policy` (module `dns_static`,
without a migration) and are part of the gateway model (`gw.dns_records`): the reconcile adds / changes / removes records with the comment
`mtc-dns`; manual records (another comment) are shown and left alone, the same manual record is taken over only by a comment change
(`find where … comment!="mtc-dns"`). Without the `dns_static` inventory (a slow section) nothing is reconciled; a model without the key
`dns_records` (None) leaves the records alone – nothing is deleted by mistake. The plan fingerprint (`switchcfg.basis`) includes the mtc-dns records.

Check: every intent network (DNS in the DHCP of the gateway networks from the inventory `dhcp_networks`) and every VPN server (`dns`, empty =
the gateway) – the first DNS = the gateway address in that network and the firewall lets DNS in from the zone (`mtc-fw: input sluzby <zone>`, for VPN
`svc_dns`); additionally `allow-remote-requests`. The result ok / public DNS / another server / without DHCP. A mismatch can be confirmed
as intended (`ack`), the alert `dns_mismatch` only when the site has records and has not turned the alert off. Audit
`dns.records_save`, `dns.check_options`. Not verified on a real gateway (mainly `find type=A` for records without a type).

## Security review 3 Dec 2026

An independent code review (a second session) found two medium and six minor weaknesses. State:

- **Network scanning via "Add foreign device" (medium) – fixed.** Formerly the controller could be sent to any
  IP and port (`extdev.parse_address` excluded only loopback etc.) – scanning networks, the controller address, certificate
  fingerprints of devices of other customers through tunnels. Now `extdev.check_site_address`: only non-public addresses
  from the site's internal networks (`site_networks` = subnets from the intent + connected networks from the inventory of the site's
  devices, without /31 and /32), never the tunnel range or the controller address. It applies to the test, adding, an access
  change and regular polling (even previously added devices outside the site networks report an error instead of a query).
- **Site key + automatic adoption (medium) – fixed.** The site key is in the default configuration of every
  prepared device (in the Netinstall files too), so permanently enabled automatic adoption let into
  management (in remote mode even with an SSTP account) anyone who obtained the key. Now (migration 0061)
  `site.auto_adopt_until` – adoption is turned on only for 1–168 h and closes by itself – and optionally
  `site.auto_adopt_serials`: automatically only listed serial numbers, the others wait for a human (audit
  `device.auto_adopt_skipped`). Sites that had it on got a 24 h window from the update. The UI explains the risk when
  turning it on. Rotating the site key already existed (Deployment → Rotate key).
- **A spoofed source of logs and NetFlow – fixed for remote mode.** The concentrator has `rp-filter=strict`: a packet
  from a tunnel must have a source reachable via the same tunnel, a device cannot pose as another. *Limitation:* a concentrator
  with several links and asymmetric routing would be broken by strict – we do not support such a concentrator. In local
  mode (without tunnels) anyone in the management network can spoof the source; the solution is a separate management network.
- **Database tests in GitHub CI – fixed.** CI installs PostgreSQL from Debian, runs the whole test suite twice
  (pgwire and real psycopg) and `tests/db/run.sh` (migrations there and back, RLS checks). `MTC_REQUIRE_DB=1`
  ensures the database tests are not silently skipped in CI. The local CI before every commit ran them before too.
- **"Open device" via `http://` – fixed:** HTTPS; only for SwOS (which has no HTTPS) HTTP with a warning.
- **Finding out whether an e-mail exists in the system (a customer admin when adding a user) – not yet.**
  The response reveals whether the account already exists (a new one gets a temporary password). The clean solution is an e-mail invitation
  with a link for both variants; it will come with invitations. The impact is low (only a customer admin, the audit is written).
- **The account lock after 5 failures can be abused for deliberate locking – a conscious compromise.** Consider progressive slowing
  instead of a hard lock and counting by source address.
- **`role_binding` without RLS – intentional** (the login needs it before the customer is known); access only via
  services that filter by customer.

## Emergency access and the settings sheet (`mngport.py`, migration 0075, mockup 50)

After the core switches were cut off on 16 Dec 2026 the missing piece was a way in that no change from the controller can
take away, and a piece of paper that says where it is.

- **MNG port** – one port of a managed switch (`device_intent.mng_port`, stored under the current port name like the port
  exceptions; NULL = none). `switchcfg.build` makes it an access port in the management network (`mng: true`, bridge port
  comment `mtc MNG`), whatever the site default or a neighbour on it says. It cannot be the uplink or a LACP member
  (a blocker), it cannot have a port exception or be in an intent bond (`intent.validate_device` refuses), and the direct
  port plans refuse it (`plans.create_port_plan`, `create_ports_plan`); a bulk change skips it and says so. The only way
  to change it is `PUT …/devices/{id}/mng-port` (`mngport.set_port`, audit `device.mng_port`), which on a managed device
  deploys the change by the ordinary reconcile with the automatic revert. A change made in WinBox is drift like any
  other: the reconcile proposes the return. Switches only – an AP has no spare port (it is reached from the MNG port of
  the switch above it) and a gateway has its administration zone. On a monitored device the port is only stored; the
  clean configuration of the takeover builds it.
- **MAC WinBox only from the management network** – the clean configuration of every managed switch and AP creates the
  interface list `mtc-mgmt` with the management interface (the bridge, or `vlan<id>-mgmt` above it) and points
  `/tool mac-server mac-winbox` at it; MAC-Telnet stays off (`allowed-interface-list=none`). Neighbour discovery is left
  on, so the switch is visible in WinBox → Neighbors from the MNG port. The reconcile brings already managed devices to
  the same state once the inventory has the `mac_winbox` section (collected hourly); that change is never applied
  without approval. The gateway keeps its own rule (`gwcfg`, administration zone).
- **Settings sheet** – `GET …/devices/{id}/sheet` (`mngport.sheet`): identity, management address, uplink, the MNG port,
  ports as they are in the last inventory (neighbouring identical idle ports folded into one row), site networks, the
  last change from the controller. The interface renders it into the print area and calls the browser print; it works
  for monitored devices too. It contains no secrets – the sheet ends up taped inside a rack, so the administrator
  password is only referred to.

Not verified on real hardware: MAC WinBox through the `mtc-mgmt` list on a bridge with VLAN filtering (bridge style and
`vlan<id>-mgmt` style), and the MNG port on CRS1xx/2xx switch chips.

## Dangerous changes (`danger.py`, mockup 51)

Save = deploy is convenient until one of the steps cuts a switch off. A step that can do that is **dangerous**: red in
the preview, and never deployed automatically.

- **What is dangerous** (switch and AP, decided in `switchcfg.reconcile`, which returns `danger: [{change, why}]`):
  anything on the uplink (native network, kind of frames, a network taken away, the port switched off or put into the
  bridge); the management network (the bridge's VLAN, the management network taken from the bridge, the management
  address); the same changes on a port with a switch or AP behind it (an MNDP/LLDP neighbour, `_infra_neighbor`); LACP
  created, removed or with other members; a network removed where clients are right now (fresh rows of the client
  table for that port / VLAN). A bond stands for its members. Gateway (`gwcfg.reconcile` describes its changes with
  fixed sentences, `danger.gateway` recognises them; a test checks the sentences are still written that way): a
  network's address changed, a network or its DHCP server removed, administration no longer allowed from an address, a
  VPN server removed with its clients.
- **Never dangerous**: adding a tagged network, an end-device port (network, profile, PoE, description), DHCP ranges
  and reservations, DNS records, Wi-Fi.
- **Never automatic**: the dangerous steps are stored with the plan (`config_plan.changes.danger`) and
  `plans.approve_plan` refuses such a plan unless the caller passes `danger_ok` – one gate for every path (saving the
  intent in `autoapply`, the automatic reconcile, bulk changes, the adoption flow). Only
  `POST …/plans/{id}/approve` with `{"danger_ok": true}` passes it, i.e. a person with the right to approve who ticked
  the confirmation; the audit record of the approval lists the confirmed steps (`danger_confirmed`).
- **One dangerous step holds the whole plan of the device** – the safe steps are not split off, so the device never
  stays halfway. Other devices of the site are deployed as usual.
- **Interface**: after saving, a dialog shows the steps (dangerous ones in red with the reason), the safeguards
  (commit-confirm, what it does not see, the MNG port of the device) and a tick box that unlocks "Deploy". The same
  dialog opens from Activity → Changes, where such a plan is marked.

Not covered: the multi-link (WAN) scenario and VPN wizards – they are explicit actions with their own preview.
Not verified on real hardware.

## The safeguard also watches the devices behind (`guard.py`, migration 0076)

Commit-confirm confirmed a change as soon as the changed device itself reported again. On 16 Dec 2026 that was not
enough: the change on core1 was confirmed while core2 behind it was cut off. Now the confirmation waits for the devices
below the changed one in the settled map (`infra_state.parent`, the tree the restart windows use).

- **Watched** are the devices below it that reported within 3 minutes before the change was sent (`FRESH`) and are not
  inside a restart window of their own. A device that was offline before says nothing about the change. A watched device
  stays watched after the controller marks it offline (5 minutes), and what is below is noted when the change is handed
  over (`guard.snapshot`), because the map may be rebuilt without a cut-off device.
- On every report of the changed device (`services.checkin`): all watched devices reported after the change was
  applied → `ok`, the confirmation is sent as before; some have not yet and less than 150 s passed (`GRACE`) → `wait`;
  after that → `hold`: no confirmation, so the device reverts the change itself when its 5-minute deadline runs out.
  The verdict is not sticky – a late device still lets the change through before the deadline.
- The last look is stored with the plan (`config_plan.guard`); when it starts to hold, the audit gets
  `plan.guard_hold` with the silent devices. The reason is shown in the apply bar ("waiting for the devices behind
  it…", "the change was reverted – …"), in the device's change log and in the `change_rolled_back` alert.
- `kick_needed` does not hurry a confirmation that still waits.
- It applies to every plan with a revert (ports, reconcile, DHCP, hardening, VPN, WAN); the takeover has its own
  confirmation.

What it does not see: the traffic of clients (they do not report to the controller) and third-party devices. A false
hold is possible when a device behind fails for another reason in the same minutes – the change is reverted and can be
deployed again. Not verified on real hardware.

## Personal RouterOS accounts (`rosaccounts.py`, migration 0077, mockup 52)

Everybody logging in to WinBox as `admin` makes the change history of a device useless ("who did it?"). A controller
user can have a named account on the devices instead – for WinBox, and for the emergency when the controller is down
(the account lives on the device, reachable from the MNG port).

- **Account** (`ros_account`, per controller user, not tenant data): one name everywhere, proposed from the e-mail
  (`karel.dvorak@…` → `kdvorak`), unique; `admin`, the controller's service account and names starting with `mtc` are
  refused. `scope` `all` = wherever the user has a role (it follows `role_binding`: a tenant added = accounts made,
  removed = accounts removed), `selected` = only the ticked tenants. A superadmin sets it up
  (`PUT /api/admin/users/{id}/ros-account`).
- **Rights**: the role in the tenant → a built-in RouterOS group: superadmin and tenant administrator `full`,
  technician `write`, read-only `read`.
- **Password** (`ros_account_tenant`, tenant data with RLS): generated (20 characters without look-alikes), another
  one for every tenant, sealed with `SecretBox` (context `rosacct:<user>:<tenant>`). **Only the owner can see it** –
  `POST /api/admin/me/ros-accounts/reveal` after entering the controller password again; every look is audited
  (`ros_account.reveal`, a wrong password `ros_account.reveal_failed`, committed before the error) and rate limited.
  An administrator never sees it: a superadmin (all tenants) or a tenant administrator (their tenant) can only have a
  new one generated (`…/ros-account/reset`). The owner may set an own password (12–64 printable ASCII); the controller
  password is refused.
- **Devices**: managed ones always. Monitored ones are the one exception to "the controller does not change a
  monitored device": an operator can allow the accounts globally (`system_setting` `ros_accounts`) and per site
  (`site.ros_accounts`: NULL = as the global setting). Turning it off removes the accounts the controller made there.
  Where it is not allowed, the owner's profile shows a command to paste into WinBox.
- **Delivery**: `rosaccounts.sync` (the worker every round, and every change of an account, a role or the settings)
  compares what each device should have with what the controller put there (`ros_account_device.state`:
  `{name: {u, g, r}}`, `r` = the password revision) and queues the `accounts` device command; the audit gets
  `ros_account.push` with names and groups. The password is decrypted only when the script is rendered for the
  device – never in `device_command.params`, the audit or a log. The script touches only users with the comment
  `mtc user`; a user of the same name made by hand is left alone. Removing a device from the controller removes them.

Not verified on real hardware. A password change reaches a device at its next report; an offline device keeps the old
password until it comes back.

## Manual changes (`manual.py`, migration 0078, mockup 53)

Somebody changes a device in WinBox. The controller already reads that from the device history (`changelog.py`,
table `config_change`); this turns every such change into a **record that has to be closed** and that can be traced
back: who, from where, when, with which commands, what the configuration looked like before and after, and who
decided what about it.

- **Backups.** When a change made by hand is recorded (`manual.recorded`), the last backup older than the change is
  linked as `backup_before` and the first one taken after it as `backup_after`. If there is none yet, a backup is
  requested at once (`device.backup_at = NULL`, the worker takes it on its next round; only for devices with backups
  turned on) and linked when it is stored (`manual.backup_stored`, also when the export is identical to the last
  version). Linked backups are pinned (`device_backup.pinned_until`, 400 days) – the retention never prunes them.
- **Decision** (`decision`, `decided_at`, `decided_by`, `note`, `detail`): written once, by a tenant administrator
  or a superadmin; a technician only reads. The application role may update only these columns and the backup
  links – not who did what (`tests/db/checks.sql`). Nothing in the interface deletes a record; records expire after
  400 days with the rest of the change history.
  - **Managed device that differs from its intent** (`manual.drift`): the controller cannot tell which record caused
    which difference, so the difference of the device is decided as a whole and the decision closes all its open
    records. `reconcile()` now also returns the ports it would touch (`ports`); a port among them that an exception
    can describe (`switchcfg.ports_as_is(..., every=True)` – every port but the uplink, the MNG port and bond
    members) or a bond made by hand can be **accepted**: its present state is saved into the device intent
    (`takeover._merge_as_is`), nothing goes to the device, and a reconcile or a clean rebuild keeps it from then on.
    Everything else – and whatever the administrator chose to return – is **reverted** by an ordinary reconcile plan
    (a draft from `generate_switch_plans(only={device}, auto=False)`): it is approved like any change, dangerous
    steps wait for the confirmation (B7) and the safeguard watches it (B9). `detail` keeps what was accepted, what
    is being reverted and the plan; the log shows the state of that plan.
  - **Change outside the managed part, or a monitored device**: the record can only be **acknowledged** (with a
    note). Acknowledging is refused while a managed device differs from its intent.
- **The controller's own work** is not a manual change, but the device may write it into its history under a human
  name: a script the check-in runs acts as the owner of the check-in scheduler (whoever adopted the device). A change
  whose whole time span falls into the controller's own command (`device_command`: 30 s before it was sent to 60 s
  after it finished) or plan on that device is closed by the system as `own` ("probably a change from the
  controller", with the command or plan it coincides with). It stays in the log and in the change history; it is not
  offered for a decision. The price: a change made by hand in the very same minute gets the same label.
- **Clean rebuild.** The controller never merges into a running configuration, so a clean configuration built from
  the intent (takeover, rebuild) contains neither changes outside the managed part nor undecided ones – an
  acknowledgement protects nothing. The takeover preview therefore lists them (`manual.lost`, `manual_lost`) with a
  button that copies their commands, to be put back by hand afterwards. The controller does not replay them: it
  would run commands it does not understand inside a rebuild.
- **API**: `GET …/devices/{id}/manual` (open records, the last decisions, the difference), `POST …/manual/decide`
  `{ports, bonds, note}`, `POST …/manual-changes/{id}/ack` `{note}`, `GET …/manual-changes?days=&who=&device=&state=&q=`.
  Audit: `manual.decide`, `manual.ack`.
- **UI**: device panel → Statistics and history: "Manual changes to decide" above the change history, with the
  commands, both backups and their difference; the decision dialog (accept / revert per port, what can only be
  reverted, dangerous steps in red). Activity → Manual changes: the log across the customer with filters (who,
  device, period, waiting / decided, text) and a CSV export.
- **Limits.** The device history lives in the device memory: a change made shortly before a restart is found only by
  the backup comparison, without a name. Where the change came from (WinBox, address) is known only when the device
  sends its log to the controller. Accepting covers ports and bonds; a change on the uplink, the management network
  or the MNG port can only be reverted.

## Plan (agreed, not done yet)

The order as agreed; each item says what needs to be decided or verified beforehand.

1. **Key length of the own CA and certificates** – today RSA 2048 (because of `fetch` and SSTP on RouterOS, which offers no ciphers
   other than RSA); add a choice of 3072/4096 bits. **First verify on a real MikroTik** that a longer key
   works with both `fetch` and SSTP. Data in the database are not affected (AES-256-GCM, `SecretBox`).
2. **Firewall** (mockups 26–28), step by step: ~~overview and check~~ (done, see above) → ~~editing rules between zones with exceptions~~ (done, see above) → port forwarding with a risk check → blocking
   and temporary exceptions. Edits only on a gateway managed by the controller, always with a command preview and an automatic revert;
   **try only on a test MikroTik**. Bulk device takeover and import from The Dude are not done.
3. **Change preview before applying** (mockup 17) – a comparison of what changes, manual editing of the command only for selected
   roles, "Revert this change".
   - **Checking commands against the console dictionary**: a manually edited command is verified before sending against a list
     of paths, commands and parameters for the RouterOS version of the given device (a typo in a path or a parameter, an invalid
     value, unclosed quotes). It checks the syntax, not the intent. Dictionary source: a `/console/inspect` listing
     from the device itself, or ready-made listings of the restraml project (tikoci) – **first verify their licence**
     and size; only what the licence allows goes into the package, and nothing is downloaded without an operator instruction.
3a. **A backup link and routing networks via another link** (the brief "Dual-WAN Failover, SLA Monitoring and PBR"),
   step by step: ~~reading and analysing today's setup~~ (done, see above) → link switching (Netwatch with probes
   held on the link via rules by target, several targets, a delay before returning, deleting connections translated to
   a dead link, uniform logging → alert and incident) → routing networks via another link with a backup (tables
   filled via `default-route-tables`, rules for internal targets first) → NAT and inbound connections (masquerade on
   every link, a connection mark by the incoming link, FastTrack only for connections without a mark). The router itself
   decides about the switchover, the controller only configures and shows. Only RouterOS 7.25+, only the REST API. **Try only on a test
   MikroTik with two links.**
3b. **Ideas from TikManager** (astukestarr/tikmanager, MIT; mockups 29–31, order agreed on 3 Dec 2026).
   ~~device-mode check at adoption~~ (done, see Device-mode). Further, each step only after "postav to":
   - **Blocking** (mockup 29, the tab Firewall → Blocking and exceptions), applies to a customer with site exceptions,
     only on managed gateways, via a plan with a preview and an automatic revert:
     - *Countries*: ranges from DB-IP Lite (country, CC BY 4.0, already in `geoip.py`; only the operator uploads / downloads it).
       Onto the gateway as an address list `mtc-geo` with entries with a `timeout` – those are not stored in the configuration, they disappear after a
       restart and do not grow the export or the backup. Uploaded by a script in batches with `:delay` and a `cpu-load`
       check; gateways below 128 MB RAM are skipped. Dropped in `/ip firewall raw` (before connection
       tracking, cheap for the CPU), with an `accept` for `mtc-never` before it. The mode "allow only selected" with an empty
       list would block everything – so after boot a scheduler disables the rule and only uploading the list enables it.
     - *Known malicious networks*: Spamhaus DROP, FireHOL Level 1, the same mechanism (`mtc-bad`, both directions).
       **Before building, verify the licences of both lists** (FireHOL is composed of third-party sources) and that they are downloaded only
       after the operator turns them on.
     - *Password guessing*: lines `login failure … from <address> via …` from device logs (`devlog.py`, syslog through the
       tunnel) are summed across all gateways; after N attempts within M minutes the address goes into `mtc-block` with a `timeout` on
       all managed gateways. Set by the operator (data across customers), off by default.
     - *Never block* (`mtc-never`): the controller, gateways and devices, addresses from which controller users logged in
       within 30 days, a manual list; non-public addresses are never counted.
   - **WinBox through the controller** (mockup 30) – *built 12/2026*: `winbox.py` (sessions, the user and the safeguard on the
     device, `reap` in the worker), `wbrelay.py` (the `mtc-winbox` service, an asyncio relay), table `winbox_session`
     (migration 0063, RLS), the setting Settings → Remote access (off by default), at a device ⋯ → WinBox through the
     controller. User `mtc-wbx-<name>-<hex>`, safeguard = a one-time scheduler with the same name at the device time
     + the longest session length. Idleness = no open connection through the relay after `idle_min`.
     The original design: the technician clicks "Open WinBox" (with a reason → audit); the controller
     creates a temporary user `mtc-<name>-<random>` on the device (group full for an admin, read for a
     technician, `address=` only the controller's address in the tunnel, a random password in `SecretBox` only for the duration of the session)
     and opens a TCP port from a range (default 40000–40049) that accepts connections only from the technician's public address
     and forwards them through the tunnel to 8291 of the device (asyncio, without dependencies; WinBox is end-to-end encrypted,
     the controller sees only an encrypted stream). A session of 30 min, extension up to 4 h, end after 10 min of inactivity; after
     the end the user is gone, backup + export → the changes in the configuration history. A safeguard on the device: a scheduler deletes
     the user by itself after the max. session length, in case the controller goes down. WinBox on the device stays allowed only for
     the controller's address (already today).
   - **Provider outage and required targets** (mockup 31): the link provider from the public address (DB-IP Lite ASN,
     manual override). When at least 2 sites with the same ASN go down within 5 minutes, the incidents are joined into "probably a
     provider outage". The operator sees the sites of all customers, a customer admin only their own (other
     customers only as a count). Required targets = a customer table (RLS): name, address, sites, a ping from the gateway's internal
     address; on the device as Netwatch `mtc-req:<id>` with `src-address` (the router measures every minute),
     the state is read by the inventory (the `netwatch` section already exists) → alert / incident.
4. **Incidents, the second step** – highlighting the cause and the consequences in the map, further kinds of causes (loop, STP), who
   is handling the incident.
5. **An export for support** with sensitive data hidden – when it comes, passwords and keys, serial numbers,
   SNMP communities, container variables and public addresses in a reversible form must not get through.
