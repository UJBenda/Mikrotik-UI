# UniFi → MikroTik Controller: feature mapping

> Czech version: [cs/unifi-parity.md](cs/unifi-parity.md).

State as of 2026-10-17. Goal: offer what makes UniFi Network / Site Manager useful, on top of MikroTik devices,
without overwriting configuration that the administrator has not handed over to the controller.

## Takeover principle (difference from UniFi)

A UniFi device is always fully controlled by the controller after adoption. A MikroTik in the field has an
existing configuration that cannot be overwritten blindly. Therefore:

- Adoption changes only `mtc` objects (tunnel, service account, check-in).
- Each module has a mode per device: **observe** (default – only reads and reports deviations) or **manage**
  (enabled by the admin, who sees the change plan beforehand).
- Changes always go as a **plan** (generated script + description) that the admin approves; applying it is audited.
- Configuration the controller does not manage stays untouched.

This corresponds to UniFi **Blueprints + Drift Inspector**: the desired state of a site, a visible device
deviation, a deliberate reconciliation.

## Mapping

| UniFi | MikroTik / RouterOS v7 | Controller module | Status |
| --- | --- | --- | --- |
| Device adoption | `/tool fetch` + import, SSTP tunnel | adoption | done (F0) |
| Multi-site, roles, MSP groups | – | tenants, sites, roles | done (F0) |
| Admin Activity log | – | audit_log (append-only) | done (F0) |
| Remote management (Site Manager) | outbound 443 (SSTP + HTTPS) | connectivity | done (F0) |
| Site overview, device list | `/system/resource`, `/system/routerboard` | inventory | F1 – tonight |
| Backups | `/export` + `/file/read` in 32 KiB chunks over REST | backups | F1 – tonight (experimental) |
| Update Manager | `/system/package/update`, `/system/routerboard` | versions and updates | RouterOS and RouterBOOT update with one button (blocks versions with a critical known issue, alert when it fails); staged site update done |
| Release notes for an update | `download.mikrotik.com/routeros/<version>/CHANGELOG` | updates | changelogs of all intermediate versions, filtered to components the device uses; important changes (`!)`) on top |
| Topology | `/ip/neighbor` (MNDP/LLDP), bridge host | topology | F2 (neighbors already in the inventory) |
| Client list / insights | DHCP lease, ARP, bridge host, wifi registration | clients | done (list + location) |
| Port Manager, VLAN viewer | `/interface/bridge/port`, `/interface/bridge/vlan`, `/interface/ethernet/monitor`, `poe/monitor` | VLAN | port table (speed, duplex, SFP, PoE, PVID/tagged VLANs) + analysis done (read-only), management F3 |
| STP state (port insights) | `/interface/bridge/monitor`, port roles in `/interface/bridge/port` | STP | root bridge, blocked ports, warnings (STP off with multiple links, foreign root) – read-only |
| Networks (VLAN per site) | VLAN interfaces, `/ip address`, DHCP server/relay, pool + leases | Networks and DHCP | network table (VLAN, router, subnet, DHCP server/relay, leases, free, on how many devices the VLAN is) + bridge settings (STP, VLAN filtering, IGMP/DHCP snooping, trusted) done (read-only); creating networks F3 |
| Static IP / DHCP reservations (Client → Fixed IP) | `/ip dhcp-server lease` make-static/set/add, `/ip dhcp-server option`, ARP | Networks and DHCP | server lease overview (IP, MAC, vendor, hostname, type, location, note, DHCP options), manual IPs from ARP, conflicts, address map, free IP suggestion, reservation/change/removal, DHCP options per client, address lists, blocking, CSV export – plan with revert ✅ (UniFi only has Fixed IP in the client detail) | ✅ |
| Rogue DHCP Server Detection, DHCP Guard | `/ip dhcp-server alert` (unknown-server), bridge `dhcp-snooping` + port `trusted` | Networks and DHCP | alert from the DHCP alert; trusted ports computed from the path to the DHCP servers (servers, relays and their target found among clients, the device's DHCP client, manual sources); plan per device with automatic revert; a device with an unknown path is skipped | |
| Blueprints + Drift Inspector | – | site policies + plans | base tonight (NTP) |
| NTP / time (implicit in UniFi) | `/system/ntp/client`, `/system/ntp/server` | NTP | tonight (first write module) |
| WiFi networks (SSID) | `/interface/wifi`, `/interface/wireless` + CAPsMAN | CAPsMAN | overview of radios/SSIDs/clients/signal and CAPsMAN APs done (read-only); SSID management F4 |
| Radio Manager, RF scan | `/interface/wifi/radio`, `/interface/wifi/scan` | CAPsMAN | F4 |
| Alerts and notifications | netwatch, log, polling | alerts | F1 (offline already exists) |
| ISP Viewer (latency, loss, uptime) | `/tool/netwatch`, ping from the gateway | WAN monitor | F1 |
| Traffic Insights | traffic-flow (IPFIX); RouterOS has no DPI | traffic | F2 |
| Speed test | `/tool/speed-test`, `/tool/bandwidth-test` | diagnostics | F2 |
| Site Magic SD-WAN | WireGuard between gateways | site-to-site | later |
| Guest portal, vouchers | Hotspot | hotspot | later |
| Zone-based firewall | `/ip/firewall` | firewall | F5 (address lists → own chains → full management) |
| Remote web/SSH to the device | – | PAM via the controller | F3 |

## Tracking RouterOS development

RouterOS changes fast and fixes as well as regressions arrive in patch versions. The controller therefore keeps a
table of known issues (`ros_versions.py`) that affect it and shows them on devices. Currently it contains:

| Version | Issue | Impact on the controller | Source |
| --- | --- | --- | --- |
| 7.24 – 7.24.4 | A scheduler with the default start does not run (fixed in 7.24.5) | Check-in would not run – worked around with an explicit start | [7.24.5 changelog](https://forum.mikrotik.com/t/7-24-5-stable-is-released/273494) |
| 7.24+ | Reported memory leak for scheduler scripts with large output (SUP-222576) | Check-in suppresses output (`as-value`); watch memory | [7.24 thread](https://forum.mikrotik.com/t/7-24-stable-is-released/272381?page=8) |

Further findings from the research:

- RouterOS v7 now also has a long-term (LTS) channel – the controller shows it and in the future will allow
  choosing the channel per tenant/site.
- The REST API has a 60 s limit per request and cannot do continuous monitoring (`monitor` only with `once`) –
  polling therefore works with short queries
  ([REST API](https://help.mikrotik.com/docs/spaces/ROS/pages/47579162/REST%2BAPI)).
- File contents over the API used to be limited to 4 KiB; `/file/read` reads in chunks of up to 32 KiB, which
  makes it possible to download the whole export
  ([forum](https://forum.mikrotik.com/t/max-variable-size-and-reading-from-or-writing-to-files/183209)).

In the future: the worker will compare installed versions with available ones once a day
(`/system/package/update/check-for-updates` on the device) and the admin will get an overview "what is outdated and why".

## UniFi sources

- [UniFi Remote Management via Site Manager](https://help.ui.com/hc/en-us/articles/20680072882967-UniFi-Remote-Management-via-Site-Manager)
- [UniFi site management (Blueprints, Drift Inspector, Update Manager, ISP Viewer)](https://www.unihosted.com/blog/unifi-site-management)
- [UniFi Network Application 8 – Radio Manager, Port Manager, VLAN viewer, Admin Activity](https://virtualizationhowto.com/2023/12/unifi-network-application-8-new-features-and-enhancements)

## Beyond UniFi

- Security audit of every device's configuration (`hardening.py`): public IP without an input filter, open DNS
  resolver, unencrypted services, MAC server on WAN, SNMP public, SOCKS/proxy (a frequent sign of compromise),
  default `admin`. Every finding with a suggested fix.
- Release notes filtered to the components a specific device uses.
- STP overview with loop risk detection.

## UniFi Network 9.x–10.x (2025–2026) – new features and their RouterOS counterpart

Research of 17 Oct 2026 (sources below). Status: ✅ done · 🟡 partial · ⏳ planned.

### Switches

| UniFi | What it does | RouterOS / our design | Status |
| --- | --- | --- | --- |
| Infrastructure Topology (10.2) | backbone map: WAN → gateway → switches, STP, CPU, broken links | tree from MNDP/LLDP neighbors, WAN from default routes, STP root, CPU/RAM, ports on links (`infra.py`) | ✅ |
| Port Manager + Ports Insights | front panel, connected devices, port table, port profiles, PoE, VLAN | port panel with views (link, native VLAN, VLAN tagging with name and subnet, PoE, errors, anomalies), above/below ports the icon and name of the connected device (MNDP/LLDP neighbor or client from correlation, type guessed from model/hostname) and PoE W, sortable port table (anomalies, STP, connected, PoE, speed, MAC, IP, profile, native/tagged VLANs) + port editor | ✅ |
| Port Time Machine (10.2, 10.6) | 24h history of port states | `port_event` from comparing inventories (link, drops from `link-downs`, speed, duplex, PoE, PVID, tagged VLANs, STP role, neighbor, description), 90 days; timeline in the device detail and in the port editor | ✅ (scrubbing the port panel through time remains) |
| Port Anomaly (9.5) | flapping, loops, early alerts, 24h score | flapping, error and half-duplex alerts ✅; anomaly score 0–100 over 24 h per port (drops from port history, error growth, half-duplex, 100 Mb/s on gigabit, loop) ✅; `loop-protect` in the port editor, critical alert and ↻ on the port at `loop-protect-status=disable`, record in the port history ✅ | ✅ |
| STP Edge / Auto STP Edge (10.2) | edge ports to devices, faster convergence | bridge port `edge=yes/auto`; "STP convergence" warning in Infrastructure | 🟡 |
| Ethernet Port Profiles | port template (VLAN, PoE, STP, storm control) | profile = set of bridge port + bridge vlan + ethernet properties (poe-out, storm-rate…); applied via a change plan with confirmation | ✅ tenant profiles (PVID, tagged VLANs, PoE, edge, PoE watchdog), profile editing, bulk apply to ports of several switches (Ports tab, multi-port selection in the detail); storm control remains |
| Bulk port edit (Meraki) | change many ports at once | `portcfg.plan_many` – one plan with revert per switch, VLAN membership is composed across ports | ✅ |
| Link aggregation, MLAG | LACP, MC-LAG | `bondcfg`: 802.3ad bond from selected ports (VLAN and PVID carried over), MLAG pair (7.22+ `mlag-peer-port`, older `/interface bridge mlag`), bond removal | ✅ (verify MLAG in a lab) |
| Port locking (10.6) | port locked to a specific device | `learn=no` + static bridge host + switch chip ACL (CRS3xx/5xx), otherwise a bridge filter | ✅ (verify on HW) |
| Device Supervisor (10.2), Omada IntelliRecover | ping watchdog, power cycle via PoE | native in RouterOS: `/interface ethernet poe power-cycle-ping-*`, target IP/MAC of the device on the port (suggested from neighbor/client), in the port editor and in the profile | ✅ |
| Live Tools (Meraki) | ping, traceroute, cable test, port restart, WoL, LED blink | `porttools`: REST `/ping`, `/tool/traceroute`, `/tool/wol`, `/interface/ethernet/cable-test`, `/interface/ethernet/blink` (verify), port and PoE restart via the command queue | ✅ (verify cable test and blink on HW) |

### Wi-Fi / AP

| UniFi | What it does | RouterOS / our design | Status |
| --- | --- | --- | --- |
| Radio Manager, Radios Overview + Time Machine | radios, channels, clients, history | Wi-Fi overview (radios, SSIDs, channels, signal, CAPsMAN) | 🟡 no history |
| Channel AI (9.5) | nightly channel plan for the whole site | actual channel from `/interface/wifi/monitor once`; site channel plan without RF scan (a scan interrupts traffic): balanced spread of APs over EU channels, no weather radar 120–128, preference for non-DFS and the current channel of running APs with clients, width by density (narrowing only), number of overlaps now → after; command to copy ✅; ⏳ apply via a plan with revert, RF scan at night | 🟡 |
| Auto TX power, band balancing (Meraki, Aruba) | power by AP density | `txpower.py`: 5 GHz by the number of APs, 2.4 GHz 6 dB lower, correction by client signal; `tx-power` in the CAPsMAN master configuration | ✅ (managed Wi-Fi) |
| 802.11k/v (Client Balancing, ClientMatch) | client steering | `/interface wifi steering` rrm+wnm (on by default, switch in the Wi-Fi settings); CAPsMAN does not enable it by itself | ✅ |
| Air Marshal (rogue AP) | spoofed APs with our SSID | AP radio scan (`/interface/wifi/scan`) manually or at night, classification own/rogue/neighbor, `rogue_ap` alert, marking known ones | ✅ (scan interrupts clients for a few s) |
| Multicast Suppressor | fewer broadcasts in the air | `multicast-enhance`, IGMP snooping on the bridge, mDNS filtering | ⏳ |
| OWE (Enhanced Open) | encrypted open SSID | `security.authentication-types=owe` (wifi package) | ⏳ |

### Gateway, firewall, routing

| UniFi | What it does | RouterOS / our design | Status |
| --- | --- | --- | --- |
| Zone-Based Firewall (9.0) | zones (Internal, External, Gateway, VPN, Hotspot, DMZ), zone matrix, Allow/Block policies, "auto allow return traffic" | zone = `/interface list`; policy = rule in `forward` (between zones) or `input` (zone → Gateway) with `in-/out-interface-list`; return traffic = `established,related` at the start; objects = `address-list`; schedule = `time=` | ◐ zone matrix, filter and NAT rules read-only (`firewall.py`); edits with commit-confirm remain |
| Master Policy Table (9.4) | firewall, NAT, routes, QoS on one page | one table from `/ip firewall filter`, `nat`, `mangle`, `/ip route`, `/queue` | ◐ filter + NAT in the device detail (read-only) |
| Object Oriented Networking (9.4) | rules for groups of clients | address lists filled from DHCP (`address-lists=` on a lease / network) | ⏳ |
| High Availability Readiness (10.6) | score: ISP, power, gateway as SPOF | multiple WANs (default routes with `distance`/`check-gateway`) ✅ in Infrastructure; ⏳ score (2 WANs, 2 concentrators, VRRP, PSU backup power from `/system health`) | 🟡 |

### Management

| UniFi | What it does | RouterOS / our design | Status |
| --- | --- | --- | --- |
| SafeOps (10.6) | test-and-confirm, revert to the last working configuration | commit-confirm: revert script + scheduler with a counter, confirmation by the next check-in | ✅ for ports (verify on HW) |
| Granular bulk updates (10.6) | controlled bulk updates | staged site update | ✅ |
| Firmware revert (10.2) | version revert | `/system package downgrade` (upload packages) – with a warning | ⏳ |
| Drift Inspector (Site Manager) | configuration deviations between sites | drift from backups ✅; ⏳ comparison with a site template | 🟡 |
| Topology Spotlight (10.6) | highlighting important clients | ⏳ highlight the path to a selected client in Infrastructure | ⏳ |
| Alarm Manager | custom alert rules | alerts + notifications (webhook, Talk, e-mail) ✅; ⏳ user thresholds | 🟡 |

### Recommended order

1. **Commit-confirm (SafeOps)** – without it VLANs and the firewall cannot be changed safely. Verify test plan 9b items 5–6.
2. **Port profiles + port changes** (PVID, tagged VLANs, PoE on/off, power cycle, edge) – the most common daily work on switches.
3. **Firewall – read-only zone matrix** from existing rules (interface lists as zones), then policies with revert.
4. **Port timeline** (Time Machine) – store port state changes at every inventory.
5. **Wi-Fi channel plan** and OWE.

### Sources

- [Introducing UniFi Network 10.6](https://blog.ui.com/article/introducing-unifi-network-10-6)
- [What's new with UniFi Network 10.2 (HostiFi)](https://www.hostifi.com/blog/what-is-new-with-unifi-network-10-2)
- [UniFi Network 10.2 now available (Dong Knows Tech)](https://dongknows.com/unifi-network-10-2-now-available/)
- [Releasing UniFi Network 9.5](https://blog.ui.com/article/releasing-unifi-network-9-5)
- [What's new in UniFi Network 9.4.17 (HostiFi)](https://www.hostifi.com/blog/what-is-new-in-unifi-network-9-4-17)
- [UniFi Zone-Based Firewall (LazyAdmin)](https://lazyadmin.nl/home-network/unifi-zone-based-firewall/)
