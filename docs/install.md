# Installing on Debian 13

> Czech version: [cs/install.md](cs/install.md).

## .deb package and web wizard (recommended)

The package is `Architecture: all` (pure Python) – one file for amd64, arm64 and armhf.

| System | Status |
| --- | --- |
| Debian 13 (trixie), amd64 / arm64 | supported – target platform |
| Raspberry Pi OS on Debian 13, arm64 | supported (Raspberry Pi 4/5) |
| Ubuntu 24.04 LTS | **does not work** – ships only pydantic 1.10 (the app needs 2.x); apt refuses the install |
| Debian 12 (bookworm) | **does not work** – pydantic 1.10, Python 3.11 |
| newer Ubuntu (26.04 LTS…) | should work if it has `python3-pydantic` ≥ 2 – not verified yet |

The package dependencies enforce minimum versions (`python3 >= 3.12`, `python3-pydantic >= 2`,
`python3-psycopg >= 3`), so on an unsupported system apt tells you right away what is missing.

```sh
wget -P /tmp https://github.com/UJBenda/Mikrotik-UI/releases/latest/download/mtcontroller_latest_all.deb
sudo apt install /tmp/mtcontroller_latest_all.deb
```

(`/tmp`, because the `_apt` user cannot read files under `/root`.) The package comes from the
[releases page](https://github.com/UJBenda/Mikrotik-UI/releases); the newest build from `main` is the pre-release
`edge` (`…/releases/download/edge/mtcontroller_edge_all.deb`). To build it yourself: `sh packaging/build-deb.sh`
→ `dist/mtcontroller_<version>_all.deb` (on any machine with dpkg-deb).

The install pulls dependencies from Debian, creates the database and the master key and runs the migrations.
At the end it prints the address `https://<server IP>/` and the **wizard code** (again: `sudo mtc-admin setup-code`).
In the browser you pick the mode:

- **Local controller** – Raspberry Pi / mini PC / VM in the same network as the MikroTiks. An IP address is
  enough, no DNS and no concentrator. The certificate is issued by the controller's own CA; devices download it
  during adoption from `http://<address>/mtc-ca.crt` and keep it only if it matches the fingerprint embedded in
  the command.
- **Central remote management** – two DNS names (admin, check-in), Let's Encrypt or your own CA;
  concentrators are added to `/etc/mtcontroller/config.toml` as before.

HTTPS certificates do not depend on Let's Encrypt: the wizard (and the script) always first issues a certificate
from the controller's own CA, so nginx starts even without DNS and internet (the browser only marks it as
untrusted). Let's Encrypt is attempted on top; if it fails, the install finishes with a warning. You can change it
any time in the UI **System → HTTPS certificate** (Let's Encrypt, upload your own PEM, reissue from the
controller CA) or with `sudo mtc-admin tls …`:

```sh
mtc-admin tls                                  # status: kind, names, validity
mtc-admin tls letsencrypt it@company.com --slot admin
mtc-admin tls custom cert.pem key.pem --slot admin
mtc-admin tls own                              # back to the controller CA
```

nginx points to `/etc/ssl/mtc/{admin,checkin}.{crt,key}`; if a new certificate fails `nginx -t`, the previous one
is restored. Let's Encrypt renewals are carried over by the hook `/etc/letsencrypt/renewal-hooks/deploy/mtcontroller`.
Devices verify the check-in: they know the controller CA; a public CA only on RouterOS 7.19+ with the built-in
root CAs enabled for fetch (`/certificate/settings builtin-trust-store`) – that is why for remote management it is
enough to use Let's Encrypt for the administration and keep the check-in on the controller CA.

The wizard also asks for the country (Wi-Fi regulation), time zone and NTP, creates the superadmin (MFA at first
login), the first company and site, writes the configuration and nginx, enables the services `mtc-web`,
`mtc-worker`, `mtc-syslog` and daily backups and makes the first backup. At the end it shows the **recovery
details** – above all the backup password; keep them (download / print). The database has no passwords (local
peer login only). Instead of a new install you can choose **Restore from backup** (`.mtcbak` file + backup password).

Backups: `/var/backups/mtcontroller`, default schedule daily at 2:30, last 14 kept; the schedule (time, days,
count) and off-site copies are set in the UI **System → Backups**; manually `sudo mtc-admin backup`.
Backup password again: `sudo mtc-admin recovery-kit`. The web part of the wizard runs unprivileged;
system settings are applied by the root service `mtc-setup-apply`, which verifies the request again.

Upgrade: download the newer package the same way and `sudo apt install` it (migrations and service restart).

## The deploy/install.sh script

Installing and upgrading from git is done by the script `deploy/install.sh`. It uses only Debian packages
(no PyPI) and can be run repeatedly.

```sh
git clone https://github.com/UJBenda/Mikrotik-UI /root/Mikrotik-UI
cd /root/Mikrotik-UI
./deploy/install.sh --admin-host mtc-admin.company.com --checkin-host mtc-checkin.company.com \
  --controller-ip 10.10.0.10 --admin-net 10.10.0.0/24 --certbot admin@company.com
```

Without `--certbot` (or when Let's Encrypt fails) nginx runs with a certificate from the controller CA and
Let's Encrypt can be set up later (`mtc-admin tls letsencrypt EMAIL` or in the UI). `--lab` additionally
disables certificate verification on the MikroTiks – lab only, see [test-plan.md](test-plan.md).

Upgrade: `git pull && ./deploy/install.sh` (configuration, keys and DB stay, new migrations are applied,
services are restarted).

## What the script does

| Step | Result |
| --- | --- |
| Packages | `python3-starlette`, `python3-uvicorn`, `python3-psycopg`, `python3-pydantic`, `python3-cryptography`, `postgresql`, `nginx`, `ieee-data` (vendors by MAC) |
| User | system user `mtcontroller`, no shell |
| Application | `/opt/mtcontroller/app` (root-owned, read-only), wrapper `/usr/local/sbin/mtc-admin` |
| Configuration | `/etc/mtcontroller/config.toml`, `master.key`, `vpn1.password`, `vpn2.password` (0640 root:mtcontroller) |
| Database | roles `mtc_owner` (schema owner, migrations only as root) and `mtc_app` (application, `NOBYPASSRLS`); peer authentication over the unix socket, no passwords over the network |
| Migrations | `mtc-admin migrate` |
| Services | `mtc-web`, `mtc-worker` with a systemd sandbox |
| nginx | admin hostname only from the admin network, check-in hostname only `/api/checkin`, `/adopt/`, `/enroll/`, `/healthz`; unknown hostname = TLS refused |

## After the install

1. Fill in `[[tunnel.concentrators]]` in config.toml and `systemctl restart mtc-web mtc-worker`.
2. `mtc-admin create-superadmin admin@company.com`
3. `mtc-admin concentrator-script vpn1` → paste into the concentrator, fingerprint into config.toml.
4. `mtc-admin concentrator-check`, then `mtc-admin doctor` (checks the whole installation)
5. Route to the tunnel pool via the concentrator.
6. Host firewall: from the internet only 443 (and 80 for certificate renewal), SSH only from the admin network.

## Two concentrators

In `[tunnel]` set `manage_routes = true` and run `./deploy/install.sh` again.
The script adds the drop-in `/etc/systemd/system/mtc-worker.service.d/routes.conf`
(CAP_NET_ADMIN and netlink – nothing else) and the worker maintains `/32` routes to devices
via the concentrator they are connected to (`ip route show proto 186`).
The gateway is the address from `api_url`, otherwise `route_via` of the concentrator.

## Backups

The encrypted backup (`.mtcbak`) contains the database, configuration, `master.key`, the controller CA
and the nginx certificates. Schedule and targets: UI **System → Backups**. Without the backup password
(recovery details, `sudo mtc-admin recovery-kit`) nobody can restore it – not even you.

### Off-site copies

Everything about backups is in the administration under **Management → Backups**: when to back up, how long
to keep backups and where to copy them.

**Retention** has three tiers that add up: the last N backups, weekly (one from each of the last W weeks)
and monthly (one from each of the last M months). The first backup of a week and month is kept.
Example "14 backups back plus monthly for a year" = last 14, monthly 12. The server and each cloud target
have their own retention – the server can keep a short history and the cloud a long archive.

After each backup the controller copies the file to all enabled targets and prunes old ones there (each
target has its own retention). The cloud does not need to be trusted – the backup is encrypted on the server.
Every controller needs its own folder (retention deletes the oldest backups in the folder).

**Nextcloud** – in Nextcloud Settings → Security → *Create new app password*; in the target enter the
address (`https://cloud.company.com`), user, app password and folder. The *Verify* button tries to log in
and creates the folder.

**Google Drive** – create your own OAuth client once (Google does not allow a shared ID for all installations):

1. [Google Cloud Console](https://console.cloud.google.com/) → new project → *APIs & Services →
   Library* → enable **Google Drive API**.
2. *OAuth consent screen*: type External (or Internal in Workspace), app name, e-mail;
   scope `…/auth/drive.file`. **Publish app → In production** – in the Testing state the login expires
   after 7 days. The `drive.file` scope does not need Google verification.
3. *Credentials → Create credentials → OAuth client ID* → type **TVs and Limited Input devices**.
4. Paste the Client ID and Client secret into the target in the administration, *Save*; a code shows in the
   table – enter it at <https://www.google.com/device> under the account that should receive the backups.

The controller sees only files it created itself (folder *MikroTik-Controller*), not the whole drive.

**Dropbox** – create your own app once:

1. [Dropbox App Console](https://www.dropbox.com/developers/apps) → *Create app*: **Scoped access**,
   **App folder**, any name.
2. *Permissions* tab: tick `files.content.write` and `files.content.read`, *Submit*.
3. Paste the **App key** (not the App secret) into the target in the administration, *Save*. A link shows in the
   table – open it under the account that should receive the backups, allow access and paste the code Dropbox
   shows into the field next to it.

Backups will be in the folder *Apps/<app name>* (optionally in a subfolder); the controller sees nothing else.

**OneDrive** (personal and business):

1. [Microsoft Entra](https://entra.microsoft.com/) → *App registrations → New registration*:
   *Accounts in any organizational directory and personal Microsoft accounts*; leave the redirect empty.
2. *Authentication → Allow public client flows*: **Yes**.
3. *API permissions → Microsoft Graph → Delegated*: `Files.ReadWrite.AppFolder`
   (and `offline_access`).
4. Paste the *Application (client) ID* into the target (tenant `common`; business accounts only:
   `organizations` or the tenant ID), *Save* and enter the code at <https://microsoft.com/devicelogin>.

Backups will be in the folder *Apps/<app name>*; the controller sees nothing else.

The state of the targets is shown in Management → Backups and by `mtc-admin doctor`; when a backup is missing for
longer than the schedule allows, or a copy fails twice, a notification goes to the `[[notify]]` targets without
tenant restriction.

### Restore on a clean server

Install the package, choose **Restore from backup** in the wizard, upload the `.mtcbak` (from the server, the UI
or the cloud) and enter the backup password. Data, users, backup targets, the controller CA and your own nginx
certificate are restored; an older backup is migrated forward. Switch the old server off – both would write into
the same cloud folder. From the command line: `sudo mtc-admin restore FILE`.

### Restore on another server or another version

First assess the backup with a dry run – nothing changes:

    sudo mtc-admin restore FILE --check

It prints the application and schema version in the backup, how many migrations will run after the restore, the
PostgreSQL version of the backup and of this server, and the addresses devices connect to, including where they
point now.

- **Older backup, newer application:** works. Missing migrations run by themselves after the database restore.
- **Newer backup, older application:** the restore is refused before anything is touched. Install at least the
  same package version the backup comes from.
- **PostgreSQL:** the server must have the same or a newer major version than the one where the backup was made.
- **Addresses:** devices connect to the names from the configuration in the backup (`ui_host`, `checkin_host`,
  SSTP addresses). The new server must be reachable under the same names (redirect DNS) or the same IP. Switch the
  original controller off.
- **A server that already has data:** the restore needs `--force` and makes a safety backup of the current state
  before overwriting (encrypted with the existing backup password – note it down). Skipping it only deliberately:
  `--no-safety-backup`.

## Useful commands

```sh
mtc-admin devices Lab                 # tenant device overview
mtc-admin device-check Lab SERIAL     # REST over the tunnel: identity, fingerprint, ports, updates
mtc-admin device-trust                # device reports "no trusted CA certificate found": command for its terminal
mtc-admin token Lab "Desk"            # adoption command from the CLI
journalctl -u mtc-web -u mtc-worker -f
systemd-analyze security mtc-web
```

## Countries and networks of traffic destinations (optional)

The traffic overview can show the country and network (ASN) of destinations. It needs the freely available
DB-IP Lite database (<https://db-ip.com/db/lite.php>, licence CC BY 4.0). The controller does not download it
by itself:

```
# manually: download "IP to Country Lite" and "IP to ASN Lite" (CSV) and import
sudo mtc-admin geoip-import country dbip-country-lite-2026-12.csv.gz
sudo mtc-admin geoip-import asn dbip-asn-lite-2026-12.csv.gz

# or with one command (the controller connects to download.db-ip.com for it)
sudo mtc-admin geoip-download
```

The database is published monthly; an older version keeps working, it is just less accurate.
