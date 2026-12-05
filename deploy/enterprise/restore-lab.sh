#!/usr/bin/env bash
# RC7: guarded restore into a NEW database on a separately initialised lab cluster.
set -euo pipefail
umask 077
: "${DMO_RECOVERY_SERVICE_FILE:?Private LAB-ONLY service file required}"
: "${DMO_RECOVERY_PASS_FILE:?Private LAB-ONLY password file required}"
: "${PGSERVICE:?Explicit lab service required}"
: "${DMO_LAB_CLUSTER:?Expected separate lab cluster identifier required}"
: "${DMO_RESTORE_DB:?NEW dmo_restore_* lab database required}"
: "${DMO_BACKUP_VERIFY_KEY:?Trusted Ed25519 public key required}"
: "${DMO_RESTORE_SCRATCH:?Existing encrypted private scratch directory required}"
: "${DMO_RESTORE_EVIDENCE:?New evidence file required}"
exec "${DMO_RECOVERY_PYTHON:-python3}" -m operations.recovery \
  --service-file "$DMO_RECOVERY_SERVICE_FILE" --pass-file "$DMO_RECOVERY_PASS_FILE" \
  restore-lab --service "$PGSERVICE" --lab-cluster "$DMO_LAB_CLUSTER" \
  --database "$DMO_RESTORE_DB" --bundle "${1:?Signed bundle directory required}" \
  --public-key "$DMO_BACKUP_VERIFY_KEY" --scratch "$DMO_RESTORE_SCRATCH" --evidence "$DMO_RESTORE_EVIDENCE"
