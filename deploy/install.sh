#!/usr/bin/env bash
# Cadence portal - one-shot server setup for Ubuntu 24.04 LTS.
#
# Run as root, from inside the extracted bundle:
#
#   sudo DOMAIN=cadence.example.com STAFF_IPS="203.0.113.10/32 198.51.100.0/24" bash deploy/install.sh
#
#   DOMAIN      the web address people will use (its DNS A record must already point at this server)
#   STAFF_IPS   space-separated addresses/ranges allowed to reach the portal itself (the office, the VPN).
#               Use the word ANY only if you really want it open to the whole internet (see DEPLOY_AWS.md).
#   S3_BUCKET   optional: turns on the nightly copy of backups to that bucket
#   NODE_MAJOR  optional, default 24 (the version it was developed and tested on)
#
# It is safe to run again: it will not overwrite an existing .env or any data. It enables the service but
# does NOT start it - the portal needs its .env filled in and its data (or a first admin) in place first.
set -euo pipefail

: "${DOMAIN:?Set DOMAIN, e.g. DOMAIN=cadence.example.com}"
: "${STAFF_IPS:?Set STAFF_IPS, e.g. STAFF_IPS=\"203.0.113.10/32\" (or the word ANY for no restriction)}"
S3_BUCKET="${S3_BUCKET:-}"
NODE_MAJOR="${NODE_MAJOR:-24}"

APP_DIR=/srv/cadence/app
DATA_DIR=/srv/cadence/data
BACKUP_DIR=/var/backups/cadence
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Run this as root (use sudo)." >&2; exit 1; }
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] || echo "WARNING: written for Ubuntu 24.04; this is ${PRETTY_NAME:-unknown}. Carry on at your own risk."
[ -f "$SRC_DIR/server.js" ] || { echo "Can't find server.js next to the deploy/ folder - run this from the extracted bundle." >&2; exit 1; }

if [ "$STAFF_IPS" = "ANY" ]; then
  STAFF_IPS="0.0.0.0/0 ::/0"
  echo "WARNING: the portal will be reachable from the whole internet. It has no MFA - see DEPLOY_AWS.md section 9."
fi

export DEBIAN_FRONTEND=noninteractive
echo "==> Operating system packages"
apt-get update -y
apt-get install -y ca-certificates curl gnupg apt-transport-https debian-keyring debian-archive-keyring unattended-upgrades openssl

echo "==> Node.js ${NODE_MAJOR}.x (NodeSource apt repository)"
if ! command -v node >/dev/null 2>&1 || [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 18 ]; then
  mkdir -p /etc/apt/keyrings
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/nodesource.gpg
  echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
  apt-get update -y
  apt-get install -y nodejs
fi
echo "    node $(node -v), npm $(npm -v)"

echo "==> Caddy (web server that fetches and renews the HTTPS certificate)"
if ! command -v caddy >/dev/null 2>&1; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y
  apt-get install -y caddy
fi

echo "==> Service user and folders"
id cadence >/dev/null 2>&1 || useradd --system --home-dir /srv/cadence --shell /usr/sbin/nologin cadence
mkdir -p /srv/cadence "$APP_DIR" "$DATA_DIR" "$BACKUP_DIR" /var/log/caddy
chown cadence:cadence "$DATA_DIR" "$BACKUP_DIR"
chmod 750 "$DATA_DIR" "$BACKUP_DIR"

echo "==> Application files"
if [ "$SRC_DIR" != "$APP_DIR" ]; then
  for f in server.js package.json package-lock.json README.md DEPLOY_AWS.md .env.example; do
    [ -e "$SRC_DIR/$f" ] && cp -f "$SRC_DIR/$f" "$APP_DIR/$f"
  done
  for d in public tools deploy; do
    rm -rf "$APP_DIR/$d"
    [ -d "$SRC_DIR/$d" ] && cp -a "$SRC_DIR/$d" "$APP_DIR/$d"
  done
fi
# The code is owned by root and read-only to the service user; only .env and data/ are writable by it.
chown -R root:root "$APP_DIR/server.js" "$APP_DIR/package.json" "$APP_DIR/package-lock.json" "$APP_DIR/public" "$APP_DIR/tools" "$APP_DIR/deploy" 2>/dev/null || true
chmod +x "$APP_DIR"/deploy/*.sh

echo "==> Dependencies (npm ci: exactly what package-lock.json says, production only)"
( cd "$APP_DIR" && npm ci --omit=dev )

echo "==> Data folder"
if [ -d "$APP_DIR/data" ] && [ ! -L "$APP_DIR/data" ]; then
  echo "    $APP_DIR/data already exists as a real folder - leaving it alone (expected only on a hand-built install)."
else
  ln -sfn "$DATA_DIR" "$APP_DIR/data"
fi

echo "==> Settings file (.env)"
if [ -f "$APP_DIR/.env" ]; then
  echo "    $APP_DIR/.env already exists - not touched."
else
  sed -e "s#__PUBLIC_BASE_URL__#https://${DOMAIN}#" \
      -e "s#__BACKUP_DIR__#${BACKUP_DIR}#" \
      -e "s#__NXG360_SECRET__#$(openssl rand -hex 24)#" \
      -e "s#__NOTETAKER_SECRET__#$(openssl rand -hex 24)#" \
      -e "s#__FATHOM_SECRET__#$(openssl rand -hex 24)#" \
      -e "s#__COMPLIANCE_SECRET__#$(openssl rand -hex 24)#" \
      "$APP_DIR/deploy/env.production.template" > "$APP_DIR/.env"
  chown cadence:cadence "$APP_DIR/.env"
  chmod 600 "$APP_DIR/.env"
  echo "    Created $APP_DIR/.env with random webhook secrets. Fill in the rest (see DEPLOY_AWS.md section 5)."
fi

echo "==> Portal service (systemd)"
install -m 644 "$APP_DIR/deploy/cadence.service" /etc/systemd/system/cadence.service
systemctl daemon-reload
systemctl enable cadence >/dev/null

echo "==> Caddy configuration for ${DOMAIN}"
[ -f /etc/caddy/Caddyfile ] && cp -n /etc/caddy/Caddyfile /etc/caddy/Caddyfile.orig || true
sed -e "s#__DOMAIN__#${DOMAIN}#g" -e "s#__STAFF_IPS__#${STAFF_IPS}#g" "$APP_DIR/deploy/Caddyfile.template" > /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
systemctl enable caddy >/dev/null
systemctl restart caddy

echo "==> Log rotation"
install -m 644 "$APP_DIR/deploy/logrotate-cadence" /etc/logrotate.d/cadence

if [ -n "$S3_BUCKET" ]; then
  echo "==> Nightly backup copy to s3://${S3_BUCKET}"
  command -v aws >/dev/null 2>&1 || echo "    NOTE: the AWS CLI is not installed. Run: sudo snap install aws-cli --classic"
  echo "CADENCE_BACKUP_BUCKET=${S3_BUCKET}" > /etc/default/cadence-backup
  install -m 755 "$APP_DIR/deploy/backup-to-s3.sh" /usr/local/bin/cadence-backup-s3
  install -m 644 "$APP_DIR/deploy/cadence-s3-backup.service" /etc/systemd/system/cadence-s3-backup.service
  install -m 644 "$APP_DIR/deploy/cadence-s3-backup.timer" /etc/systemd/system/cadence-s3-backup.timer
  systemctl daemon-reload
  systemctl enable --now cadence-s3-backup.timer
fi

cat <<EOF

==============================================================================
 Installed. The portal is NOT started yet. Next:

  1. Put the portal's data in place - one of:
       a) migrating:   copy your existing data/ folder into ${DATA_DIR}/ and run
                         sudo chown -R cadence:cadence ${DATA_DIR}
       b) fresh start: set ADMIN_EMAIL and ADMIN_PASSWORD in ${APP_DIR}/.env
                         (they create the first admin once, on first start; remove the password afterwards)
  2. Fill in the integration keys in ${APP_DIR}/.env   (DEPLOY_AWS.md section 5)
  3. sudo systemctl start cadence
  4. journalctl -u cadence -f            (look for "Cadence is running")
  5. bash ${APP_DIR}/deploy/smoke-test.sh https://${DOMAIN}
==============================================================================
EOF
