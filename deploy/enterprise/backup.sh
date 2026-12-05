#!/usr/bin/env bash
# RC7: use a signed, cluster-bound backup bundle. Run as dedicated backup account.
set -euo pipefail
umask 077
: "${DMO_RECOVERY_SERVICE_FILE:?Private libpq service file required}"
: "${DMO_RECOVERY_PASS_FILE:?Private libpq password file required}"
: "${PGSERVICE:?Explicit source service required}"
: "${DMO_SOURCE_CLUSTER:?Expected source cluster identifier required}"
: "${DMO_BACKUP_DIR:?Existing encrypted private backup directory required}"
: "${DMO_BACKUP_SIGN_KEY:?Private Ed25519 key required}"
exec "${DMO_RECOVERY_PYTHON:-python3}" -m operations.recovery \
  --service-file "$DMO_RECOVERY_SERVICE_FILE" --pass-file "$DMO_RECOVERY_PASS_FILE" \
  backup --service "$PGSERVICE" --cluster "$DMO_SOURCE_CLUSTER" \
  --out "$DMO_BACKUP_DIR" --key "$DMO_BACKUP_SIGN_KEY"
