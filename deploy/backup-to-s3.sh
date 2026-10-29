#!/usr/bin/env bash
# Nightly copy of the portal's backups and key files to an S3 bucket (installed by install.sh when S3_BUCKET is
# given, run by cadence-s3-backup.timer). Needs the AWS CLI and an instance role that may write to the bucket
# (see iam-backup-policy.json). It only ever ADDS objects - nothing is deleted from the bucket - so a mistake
# or an intruder on the server cannot erase the off-server copies; let a lifecycle rule expire old ones.
set -euo pipefail

BUCKET="${CADENCE_BACKUP_BUCKET:?CADENCE_BACKUP_BUCKET is not set (see /etc/default/cadence-backup)}"
DATA_DIR=/srv/cadence/data
BACKUP_DIR=/var/backups/cadence
DAY="$(date -u +%F)"
S3="s3://${BUCKET}/cadence"
OPTS=(--sse AES256 --only-show-errors)

# The portal's own validated copies (daily, newest 30) and the audit log copy saved alongside them.
aws s3 sync "$BACKUP_DIR" "$S3/backups/" "${OPTS[@]}"

# Today's data file and audit log, as they are right now. The data file is written atomically by the portal,
# so this is never a half-written copy.
[ -f "$DATA_DIR/db.json" ]     && aws s3 cp "$DATA_DIR/db.json"     "$S3/db/db-${DAY}.json"            "${OPTS[@]}"
[ -f "$DATA_DIR/audit.jsonl" ] && aws s3 cp "$DATA_DIR/audit.jsonl" "$S3/audit/audit-${DAY}.jsonl"     "${OPTS[@]}"

# Saved meeting transcripts / archives.
[ -d "$DATA_DIR/archives" ] && aws s3 sync "$DATA_DIR/archives" "$S3/archives/" "${OPTS[@]}"

echo "cadence backup copied to s3://${BUCKET}/cadence/ on ${DAY}"
