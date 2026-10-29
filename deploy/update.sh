#!/usr/bin/env bash
# Update the portal's code from a new bundle. Keeps .env and all data. Rolls the code back by itself if the
# new version doesn't come up healthy.
#
#   sudo bash /srv/cadence/app/deploy/update.sh /home/ubuntu/cadence-portal-2026-11-20.tar.gz
#
# What it does: checks the new code parses -> copies db.json and audit.jsonl to the backup folder -> stops
# the portal -> keeps the old code in /srv/cadence/previous-app -> installs the new code and its npm
# packages -> starts the portal -> waits for /healthz. If that doesn't answer in 40 seconds, the old code is
# put back and started again. Data is never rolled back by this script (the code change doesn't touch it);
# the pre-update copy is in the backup folder if you ever need it.
set -euo pipefail

BUNDLE="${1:?Usage: update.sh <bundle.tar.gz>}"
APP_DIR=/srv/cadence/app
DATA_DIR=/srv/cadence/data
BACKUP_DIR=/var/backups/cadence
PREV=/srv/cadence/previous-app
PORT="${PORT:-3000}"
STAMP="$(date -u +%Y%m%d-%H%M%S)"

[ "$(id -u)" -eq 0 ] || { echo "Run this as root (use sudo)." >&2; exit 1; }
[ -f "$BUNDLE" ] || { echo "Can't find $BUNDLE" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
tar -xzf "$BUNDLE" -C "$TMP"
NEW="$(dirname "$(find "$TMP" -maxdepth 3 -name server.js | head -1)")"
[ -f "$NEW/server.js" ] && [ -f "$NEW/package.json" ] || { echo "That doesn't look like a Cadence bundle (no server.js/package.json)." >&2; exit 1; }
node --check "$NEW/server.js" || { echo "The new server.js has a syntax error - nothing was changed." >&2; exit 1; }

echo "==> Backing up data before the update"
mkdir -p "$BACKUP_DIR"
[ -f "$DATA_DIR/db.json" ]      && cp -a "$DATA_DIR/db.json"      "$BACKUP_DIR/pre-update-$STAMP.db.json"
[ -f "$DATA_DIR/audit.jsonl" ]  && cp -a "$DATA_DIR/audit.jsonl"  "$BACKUP_DIR/pre-update-$STAMP.audit.jsonl"
chown cadence:cadence "$BACKUP_DIR"/pre-update-"$STAMP".* 2>/dev/null || true

echo "==> Stopping the portal"
systemctl stop cadence

echo "==> Keeping the current code as $PREV (for rollback)"
rm -rf "$PREV"
cp -a "$APP_DIR" "$PREV"

echo "==> Installing the new code"
for f in server.js package.json package-lock.json README.md DEPLOY_AWS.md .env.example; do
  [ -e "$NEW/$f" ] && cp -f "$NEW/$f" "$APP_DIR/$f"
done
for d in public tools deploy; do
  rm -rf "$APP_DIR/$d"
  [ -d "$NEW/$d" ] && cp -a "$NEW/$d" "$APP_DIR/$d"
done
chown -R root:root "$APP_DIR/server.js" "$APP_DIR/package.json" "$APP_DIR/package-lock.json" "$APP_DIR/public" "$APP_DIR/tools" "$APP_DIR/deploy"
chmod +x "$APP_DIR"/deploy/*.sh
( cd "$APP_DIR" && npm ci --omit=dev )

echo "==> Starting the portal and waiting for it to answer"
systemctl start cadence
OK=""
for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then OK=1; break; fi
  sleep 1
done

if [ -z "$OK" ]; then
  echo
  echo "!! The new version did not come up healthy. Putting the previous code back."
  journalctl -u cadence -n 40 --no-pager || true
  systemctl stop cadence || true
  rm -rf "$APP_DIR"
  mv "$PREV" "$APP_DIR"
  systemctl start cadence
  echo "Rolled back to the previous code. Data was not touched (pre-update copy: $BACKUP_DIR/pre-update-$STAMP.db.json)."
  exit 1
fi

echo "OK - updated and healthy. Previous code kept at $PREV until the next update."
