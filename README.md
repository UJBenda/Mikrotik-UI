<p align="center">
  <img src=".github/assets/banner.svg" alt="MikroTik Controller – self-hosted, UniFi-style management for MikroTik RouterOS v7" width="100%">
</p>

<p align="center">
  <a href="https://github.com/UJBenda/Mikrotik-UI/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/UJBenda/Mikrotik-UI/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="RouterOS v7" src="https://img.shields.io/badge/RouterOS-v7-e11d48">
  <img alt="Debian 13" src="https://img.shields.io/badge/Debian-13%20trixie-a80030?logo=debian&logoColor=white">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white">
  <img alt="Languages" src="https://img.shields.io/badge/UI-EN%20·%20CS%20·%20DE%20·%20ES%20·%20PL-14b8a6">
  <a href="https://github.com/UJBenda/Mikrotik-UI/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/UJBenda/Mikrotik-UI?style=flat&logo=github"></a>
</p>

<p align="center">
  <a href="#-features">Features</a> ·
  <a href="#-screenshots">Screenshots</a> ·
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-roadmap">Roadmap</a> ·
  <a href="#-contributing">Contributing</a> ·
  <a href="docs/cs/README.md">Česky</a>
</p>

---

**MikroTik Controller** gives a fleet of MikroTik switches, access points and routers what UniFi
users take for granted: one web console with a live site map, every client and port at a glance,
Wi-Fi managed as one network, firmware rolled out safely, and an event timeline that tells you
*what changed and when*. It runs on your own Debian server, it is free software, and it never
asks you to open a port on the customer's router.

<p align="center">
  <img src="docs/screenshots/map.png" alt="Site map with real cabling, uplink ports, STP root and a wireless link" width="92%">
</p>

## ✨ Why it is different

- **Outbound-only, works behind NAT/CGNAT.** Devices check in over HTTPS (optionally an SSTP
  tunnel on port 443). No public IP, no port forwarding, no VPN to set up by hand.
- **Changes that can't lock you out.** Every change is applied with commit-confirm: if the device
  does not report back within 5 minutes, it rolls back by itself. Changes that would cut off
  management are refused before they are sent.
- **Read first, take over later.** Add a device in *monitor-only* mode and see everything without
  touching its configuration. Take it under management when you are ready.
- **Built for people who look after many networks.** Multi-tenant from day one: customers are
  isolated by PostgreSQL row-level security, with roles, mandatory TOTP 2FA and an append-only
  audit log.
- **Everything is configurable in the UI.** No hunting for config files – thresholds, retention,
  notifications and backups all live in the web administration.
- **Small and boring on purpose.** Python + vanilla JavaScript, every dependency from Debian
  packages, systemd services, no Docker, no build step.

## 🚀 Features

| | |
|---|---|
| 🗺️ **Topology & map** | Real cabling from bridge tables and LLDP/MNDP, ports on both ends, STP root and blocked ports, unmanaged switches detected, a time slider to see the network as it was. |
| 🔌 **Switching** | Site networks (VLANs), port profiles, port editor, LACP also on non-adjacent ports, loop protect, PoE control and PoE watchdog, port error analysis with the likely cause, port history. |
| 📶 **Wi-Fi** | One CAPsMAN per site, SSIDs with AP groups and per-password VLANs, fast roaming (802.11r/k/v), channel and power optimisation from measured surroundings, rogue AP scan. |
| 👥 **Clients** | Where every client is connected, search across all sites, connection history, Wi-Fi timeline with roaming and disconnect reasons, DHCP reservations and options, vendor by MAC. |
| 📈 **Traffic (NetFlow)** | Per-client traffic from the gateway, who talks to whom and over which service, plus findings: network scans, password guessing, unusual uploads, groups that must not reach the internet. |
| 🛡️ **Security** | Firewall overview with a zone matrix, "would this connection pass?" tester, exposure check, configuration hardening findings with one-click fixes, DHCP snooping rolled out from the topology. |
| 📡 **Wireless links** | PtP links between MikroTiks: signal, rate, loss and noise on one time axis, learned baseline and anomalies. Third-party links too – Ubiquiti airOS 8 and SNMP v1/v2c devices via templates. |
| 🚨 **Incidents & alerts** | Outages grouped into one incident with the root cause taken from the topology, maintenance windows, muting, notifications to **Telegram, Slack, Nextcloud Talk, e-mail and webhooks**. |
| 🔄 **Updates** | RouterOS and RouterBOOT updated one device at a time from the edge of the network inward, canary watch on the first device, scheduling and automatic updates in a maintenance window. |
| 💾 **Backups** | Encrypted device backups with diff between versions and a per-device change log (who changed what, also outside the controller). Controller backups to Nextcloud, Google Drive, OneDrive or Dropbox. |
| 🧰 **Provisioning** | Adopt with one command pasted into the terminal, optional auto-adoption of factory-default devices, and a pre-deployment generator: click ports and VLANs on your desk, plug the switch in on site. |
| 🌍 **Languages** | English, Czech, German, Spanish and Polish – including the setup wizard. A new language is a single JSON file. |

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/ports.png" alt="Ports"><br><b>Ports</b> – speed, PoE, what is connected, error rate with the likely cause, traffic and VLANs.</td>
    <td width="50%"><img src="docs/screenshots/wireless-link.png" alt="Wireless link"><br><b>Wireless links</b> – traffic, signal, rate, loss and noise on one time axis, anomalies highlighted.</td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/device-detail.png" alt="Devices"><br><b>Devices</b> – list with filters, device detail in a side panel.</td>
    <td><img src="docs/screenshots/clients.png" alt="Clients"><br><b>Clients</b> – where each client is connected and how it is doing.</td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/screenshots/timeline.png" alt="Timeline"><br><b>Timeline</b> – alerts, port and client events and configuration changes in one place.</td>
  </tr>
</table>

<sub>Screenshots use built-in test data with made-up devices and addresses.</sub>

## ⚡ Quick start

You need a clean **Debian 13** server (VM or bare metal; amd64, arm64 or armhf) and MikroTik
devices with **RouterOS v7**.

```sh
sudo apt update && sudo apt install git
git clone https://github.com/UJBenda/Mikrotik-UI.git
sudo cp Mikrotik-UI/packages/mtcontroller_*_all.deb /tmp/
sudo apt install /tmp/mtcontroller_*_all.deb
```

The installer prints the address of the **setup wizard** and a one-time code. The wizard asks for
the mode (local network or remote management), the administrator account and the first site,
generates certificates and the backup password, and shows a recovery sheet to keep safe.
Then add your first device: *Devices → Add device*, paste the command into the MikroTik terminal,
pick a role. Check the server any time with `sudo mtc-admin doctor`.

More details: [docs/install.md](docs/install.md) · step-by-step test deployment: [docs/test-plan.md](docs/test-plan.md).

## 🧭 How it works

```mermaid
flowchart LR
  subgraph site["Customer site (behind NAT)"]
    sw["Switches"]
    ap["Access points<br/>(CAPsMAN)"]
    gw["Gateway"]
  end
  subgraph ctl["Your Debian server"]
    web["Web & API<br/>(Starlette)"]
    wrk["Worker<br/>(inventory, plans, alerts)"]
    db[("PostgreSQL<br/>row-level security")]
    flow["NetFlow & syslog<br/>collectors"]
  end
  sw & ap & gw -- "HTTPS check-in / SSTP 443<br/>(outbound only)" --> web
  gw -- "NetFlow, syslog" --> flow
  wrk -- "RouterOS REST<br/>commit-confirm" --> sw & ap & gw
  web <--> db
  wrk <--> db
  flow --> db
  admin(["Admins & technicians"]) -- "browser, TOTP 2FA" --> web
  wrk -- "Telegram · Slack · e-mail · webhook" --> notify(["Notifications"])
```

- Each site has an **intent** (networks, Wi-Fi, port exceptions). Managed devices are aligned to it;
  monitored devices are only read.
- Every change becomes a **plan** you can preview, approve (optionally by a second person) and
  that the device reverts by itself if it loses contact.
- Secrets are encrypted at rest and never written to logs.

Architecture notes: [docs/architecture.md](docs/architecture.md) ·
UniFi feature mapping: [docs/unifi-parity.md](docs/unifi-parity.md) · Czech versions in [docs/cs/](docs/cs/).

## 🗺️ Roadmap

The core – adoption, topology, switching, Wi-Fi, clients, updates, backups, alerts – works and is
tested on real networks. Next up:

- [x] Firewall overview, zone matrix and connection tester (read-only)
- [x] Internet links and gateway routing analysis (read-only)
- [x] Incidents with root cause from the topology
- [ ] **Firewall editing** – zone rules, port forwarding, blocks and exceptions
- [ ] **Dual-WAN** – failover with SLA monitoring (Netwatch) and policy routing per network
- [ ] Check of every generated command against the RouterOS console dictionary
- [ ] External firewall mode with a read-only OPNsense integration
- [ ] SwOS switches over SNMP
- [ ] Simpler navigation and settings in one place

Have an idea or a need from your own network? [Open an issue](https://github.com/UJBenda/Mikrotik-UI/issues/new/choose) –
real-world use cases shape the priorities.

## 🤝 Contributing

Contributions of every size are welcome:

- **Try it** on a lab or a non-critical site and [report what breaks](https://github.com/UJBenda/Mikrotik-UI/issues/new/choose).
- **Translate** the interface into your language – it is one JSON file, see [docs/TRANSLATING.md](docs/TRANSLATING.md).
- **Code** – read [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and the few rules
  that keep the project safe (migrations, row-level security, ASCII RouterOS scripts).

Found a security issue? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

If the project helps you, a ⭐ on GitHub helps others find it.

## ⚖️ License

Copyright © 2026 UJBenda and contributors. Licensed under the
[GNU Affero General Public License v3.0](LICENSE): you may use, change and share it; if you run a
modified version as a network service, you must offer its source code to its users.

<sub>MikroTik Controller is an independent project, not affiliated with or endorsed by MikroTik
or Ubiquiti. MikroTik, RouterOS, UniFi and other names are trademarks of their owners. The project
is young – try it on non-critical devices first.</sub>
