#!/bin/sh
# Installation / update of MikroTik Controller on Debian 13 (trixie).
# Everything from apt, no PyPI. The script is idempotent – it is run for updates too.
#
#   sudo ./deploy/install.sh --admin-host mtc-admin.firma.cz \
#        --checkin-host mtc-checkin.firma.cz --controller-ip 10.10.0.10 \
#        --admin-net 10.10.0.0/24 [--lab] [--certbot admin@firma.cz]
#
#   Certificates: nginx always starts with a certificate from the controller CA (without importing the
#   CA the browser reports it as untrusted, devices verify the CA by fingerprint). Let's Encrypt or a custom
#   certificate can be set up any time later: mtc-admin tls … or in the UI System → HTTPS certificate.
#
#   --lab       lab: certificate verification on the MikroTiks turned off
#               (device_check_certificate = "no"). NEVER in production.
#   --certbot   tries Let's Encrypt right away (DNS of both hostnames must point here, port 80 open);
#               when it fails, the installation continues with a certificate from the controller CA.
set -eu

SRC="$(cd "$(dirname "$0")/.." && pwd)"
ETC=/etc/mtcontroller
. "$SRC/deploy/common.sh"

ADMIN_HOST="" CHECKIN_HOST="" CONTROLLER_IP="" ADMIN_NET="" LAB=0 CERTBOT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --admin-host) ADMIN_HOST="$2"; shift 2 ;;
    --checkin-host) CHECKIN_HOST="$2"; shift 2 ;;
    --controller-ip) CONTROLLER_IP="$2"; shift 2 ;;
    --admin-net) ADMIN_NET="$2"; shift 2 ;;
    --lab) LAB=1; shift ;;
    --certbot) CERTBOT="$2"; shift 2 ;;
    *) mtc_msg "neznámý parametr: $1" "unknown parameter: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" = 0 ] || { mtc_msg "spusť jako root" "run as root" >&2; exit 1; }
# A controller from the .deb package (web wizard) is updated by the package – this script has a different
# nginx template (two names), it would overwrite the systemd units and mtc-admin and break local mode.
if dpkg-query -W -f='${Status}' mtcontroller 2>/dev/null | grep -q "install ok installed" && [ "${MTC_FORCE_SCRIPT:-}" != 1 ]; then
  if mtc_lang_cs; then cat >&2 <<EOM
!! Controller je nainstalovaný balíčkem .deb – tenhle skript ho neaktualizuje.
   Aktualizace:  sh $SRC/packaging/build-deb.sh && cp $SRC/dist/mtcontroller_*.deb /tmp/ && apt install /tmp/mtcontroller_<verze>_all.deb
   (vynutit skript: MTC_FORCE_SCRIPT=1 $0 …)
EOM
  else cat >&2 <<EOM
!! The controller is installed from the .deb package – this script does not update it.
   Update:  sh $SRC/packaging/build-deb.sh && cp $SRC/dist/mtcontroller_*.deb /tmp/ && apt install /tmp/mtcontroller_<version>_all.deb
   (force the script: MTC_FORCE_SCRIPT=1 $0 …)
EOM
  fi
  exit 3
fi
APP=/opt/mtcontroller/app
DATA=/var/lib/mtcontroller

say() { printf '\n==> %s\n' "$(mtc_msg "$1" "$2")"; }

say "Balíčky (apt)" "Packages (apt)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-starlette python3-uvicorn python3-psycopg python3-pydantic \
  python3-cryptography postgresql nginx openssl ca-certificates ieee-data chrony
[ -n "$CERTBOT" ] && apt-get install -y -q certbot
python3 -c 'import sys; assert sys.version_info >= (3, 12), "Python >= 3.12"'
python3 -c 'import pydantic; assert int(pydantic.VERSION.split(".")[0]) >= 2, "pydantic >= 2 (Debian 13; Ubuntu 24.04 has only 1.10)"' 

say "Uživatel a adresáře" "User and directories"
MTC_ADMIN=/usr/local/sbin/mtc-admin
. "$SRC/deploy/common.sh"
mtc_user_dirs
install -d -o root -g root -m 0755 /opt/mtcontroller

say "Aplikace → $APP" "Application → $APP"
rm -rf "$APP.new"
install -d -m 0755 "$APP.new"
cp -a "$SRC/src/mtcontroller" "$APP.new/"
find "$APP.new" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$APP.new"
chmod -R u=rwX,go=rX "$APP.new"
rm -rf "$APP.old"
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$APP.new" "$APP"
git -C "$SRC" rev-parse --short HEAD > "$APP/VERSION" 2>/dev/null || true

cat > /usr/local/sbin/mtc-admin <<EOF
#!/bin/sh
exec env PYTHONPATH=$APP MTC_CONFIG=$ETC/config.toml python3 -m mtcontroller.cli "\$@"
EOF
chmod 0755 /usr/local/sbin/mtc-admin

say "Konfigurace" "Configuration"
if [ ! -f "$ETC/config.toml" ]; then
  [ -n "$ADMIN_HOST" ] && [ -n "$CHECKIN_HOST" ] && [ -n "$CONTROLLER_IP" ] || {
    mtc_msg "první instalace potřebuje --admin-host, --checkin-host a --controller-ip" \
            "the first installation needs --admin-host, --checkin-host and --controller-ip" >&2; exit 2; }
  sed -e "s/mtc-admin.example.cz/$ADMIN_HOST/" -e "s/mtc-checkin.example.cz/$CHECKIN_HOST/" \
      -e "s/^controller_ip = .*/controller_ip = \"$CONTROLLER_IP\"/" \
      "$SRC/config.toml.example" > "$ETC/config.toml"
  if [ "$LAB" = 1 ]; then
    sed -i 's/^device_check_certificate = .*/device_check_certificate = "no"  # LAB! in production "yes-without-crl"/' "$ETC/config.toml"
  fi
  mtc_msg "vytvořen $ETC/config.toml – DOPLŇ sekci [[tunnel.concentrators]] (connect_host, api_url)" \
          "created $ETC/config.toml – FILL IN the [[tunnel.concentrators]] section (connect_host, api_url)"
else
  mtc_msg "$ETC/config.toml existuje, beze změn" "$ETC/config.toml exists, unchanged"
fi
mtc_master_key
for f in vpn1 vpn2; do
  if [ ! -f "$ETC/$f.password" ]; then
    umask 027
    python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$ETC/$f.password"
  fi
done
chown root:mtcontroller "$ETC"/config.toml "$ETC"/*.password
chmod 0640 "$ETC"/config.toml "$ETC"/*.password

say "PostgreSQL" "PostgreSQL"
mtc_postgres

say "Migrace" "Migrations"
mtc-admin migrate

say "systemd" "systemd"
install -m 0644 "$SRC/deploy/systemd/mtc-web.service" "$SRC/deploy/systemd/mtc-worker.service" "$SRC/deploy/systemd/mtc-syslog.service" "$SRC/deploy/systemd/mtc-winbox.service" \
  "$SRC/deploy/systemd/mtc-backup.service" "$SRC/deploy/systemd/mtc-backup.timer" "$SRC/deploy/systemd/mtc-backup.path" \
  "$SRC/deploy/systemd/mtc-tls.service" "$SRC/deploy/systemd/mtc-tls.path" \
  "$SRC/deploy/systemd/mtc-netsvc.service" "$SRC/deploy/systemd/mtc-netsvc.path" /etc/systemd/system/
install -d -o root -g mtcontroller -m 0750 /var/backups/mtcontroller
if [ ! -f "$ETC/backup.key" ]; then
  (umask 077; PYTHONPATH="$APP" python3 -c 'from mtcontroller.sysbackup import new_passphrase; print(new_passphrase())' > "$ETC/backup.key")
  mtc_msg "vytvořeno heslo záloh $ETC/backup.key – ULOŽ SI HO (mtc-admin recovery-kit)" \
          "created backup password $ETC/backup.key – KEEP IT SAFE (mtc-admin recovery-kit)"
fi
say "sysctl (ignorovat ICMP redirecty)" "sysctl (ignore ICMP redirects)"
mtc_sysctl

# routes to devices via the active concentrator (tunnel.manage_routes) need CAP_NET_ADMIN
if grep -Eq '^[[:space:]]*manage_routes[[:space:]]*=[[:space:]]*true' "$ETC/config.toml"; then
  install -d -m 0755 /etc/systemd/system/mtc-worker.service.d
  install -m 0644 "$SRC/deploy/systemd/mtc-worker-routes.conf" /etc/systemd/system/mtc-worker.service.d/routes.conf
else
  rm -f /etc/systemd/system/mtc-worker.service.d/routes.conf
fi
systemctl daemon-reload
systemctl enable mtc-web mtc-worker mtc-syslog mtc-winbox mtc-backup.timer mtc-backup.path mtc-tls.path mtc-netsvc.path >/dev/null
systemctl start mtc-backup.path mtc-tls.path mtc-netsvc.path
mtc-admin netsvc-apply || mtc_msg "!! NTP: mtc-admin netsvc-apply selhal" "!! NTP: mtc-admin netsvc-apply failed" >&2
systemctl restart mtc-backup.timer
systemctl restart mtc-web mtc-worker mtc-syslog mtc-winbox
sleep 2
systemctl --no-pager --lines=5 status mtc-web mtc-worker mtc-syslog mtc-winbox || true

say "nginx" "nginx"
NGX=/etc/nginx/sites-available/mtcontroller.conf
H_ADMIN=$(sed -n 's/^ui_host = "\(.*\)"/\1/p' "$ETC/config.toml")
H_CHECKIN=$(sed -n 's/^checkin_host = "\(.*\)"/\1/p' "$ETC/config.toml")
NET="${ADMIN_NET:-$(sed -n 's/^ *allow \([0-9./]*\);.*mtc-admin-net/\1/p' "$NGX" 2>/dev/null || true)}"
[ -n "$NET" ] || NET=10.10.0.0/24
mtc_tls_hook
# controller CA for devices (devices download it and verify it by fingerprint) – even if check-in runs on LE
if ! grep -q '^device_ca_file' "$ETC/config.toml"; then
  sed -i '/^\[security\]/a device_ca_file = "/etc/mtcontroller/device-ca.crt"' "$ETC/config.toml"
  CA_ADDED=1
fi
# 1) always first the certificates nginx starts with (the controller CA, or a taken-over older LE)
mtc-admin tls bootstrap
[ "${CA_ADDED:-0}" = 1 ] && systemctl restart mtc-web mtc-worker
# 2) Let's Encrypt only on top: when it fails (DNS, port 80), the controller CA stays and we go on
NGX_CERT_DIR=/etc/ssl/mtc
sed -e "s|mtc-admin.example.cz|$H_ADMIN|g" -e "s|mtc-checkin.example.cz|$H_CHECKIN|g" \
    -e "s|10.10.0.0/24;|$NET;|" \
    -e "s|__ADMIN_CERT__|$NGX_CERT_DIR/admin.crt|" -e "s|__ADMIN_KEY__|$NGX_CERT_DIR/admin.key|" \
    -e "s|__CHECKIN_CERT__|$NGX_CERT_DIR/checkin.crt|" -e "s|__CHECKIN_KEY__|$NGX_CERT_DIR/checkin.key|" \
    -e "s|__ADMIN_HSTS__|$NGX_CERT_DIR/hsts-admin*.conf|" -e "s|__CHECKIN_HSTS__|$NGX_CERT_DIR/hsts-checkin*.conf|" \
    "$SRC/deploy/nginx/mtcontroller.conf" > "$NGX"
ln -sfn "$NGX" /etc/nginx/sites-enabled/mtcontroller.conf
rm -f /etc/nginx/sites-enabled/default
if nginx -t; then
  systemctl reload nginx 2>/dev/null || systemctl restart nginx
else
  mtc_msg "!! nginx -t selhal – zkontroluj $NGX" "!! nginx -t failed – check $NGX" >&2
fi
if [ -n "$CERTBOT" ]; then
  # webroot via the running nginx (port 80 always serves /.well-known/acme-challenge/)
  mtc-admin tls letsencrypt "$CERTBOT" --slot admin --slot checkin \
    || mtc_msg "!! Let's Encrypt se nepodařil – běží certifikát z CA controlleru. Později: mtc-admin tls letsencrypt EMAIL, nebo v UI Systém → Certifikát HTTPS" \
               "!! Let's Encrypt failed – the certificate from the controller CA is in use. Later: mtc-admin tls letsencrypt EMAIL, or in the UI System → HTTPS certificate"
fi
mtc-admin tls status

say "Hotovo" "Done"
if mtc_lang_cs; then cat <<EOF
Další kroky (viz docs/test-plan.md):
  1. doplň [[tunnel.concentrators]] v $ETC/config.toml a restartuj: systemctl restart mtc-web mtc-worker mtc-syslog mtc-winbox
  2. první admin:            mtc-admin create-superadmin admin@...
  3. skript pro koncentrátor: mtc-admin concentrator-script vpn1
  4. kontrola celé instalace: mtc-admin doctor
  5. UI: https://$H_ADMIN/  (z admin sítě $NET)
Zdravotní kontrola: curl -sk --resolve $H_CHECKIN:443:127.0.0.1 https://$H_CHECKIN/healthz
EOF
else cat <<EOF
Next steps (see docs/test-plan.md):
  1. fill in [[tunnel.concentrators]] in $ETC/config.toml and restart: systemctl restart mtc-web mtc-worker mtc-syslog mtc-winbox
  2. first admin:              mtc-admin create-superadmin admin@...
  3. concentrator script:      mtc-admin concentrator-script vpn1
  4. check the installation:   mtc-admin doctor
  5. UI: https://$H_ADMIN/  (from the admin network $NET)
Health check: curl -sk --resolve $H_CHECKIN:443:127.0.0.1 https://$H_CHECKIN/healthz
EOF
fi
