# DataManOne RC7 — high availability and disaster recovery

Development release only. No new Django migrations; retain RC6 migration 0009. Upgrade on a disposable copy first. Back up all configuration, keys, report artifacts and collector spool separately. Do not replace an existing deployment in place without validation.

## Recovery scope

RC7 adds a PostgreSQL logical backup and lab restore utility, not physical backup/PITR, a failover manager or a complete disaster recovery system. Use a dedicated POSIX backup account, trusted PostgreSQL client binaries compatible with the server, a private encrypted independent backup volume, and distinct trusted Ed25519 signing/verification keys. No automatic deletion or production restore. Backup integrity is not proof of completeness or confidentiality. Use externally managed encryption, access controls, replication and immutable off-site copies. A `pg_restore --list` check is not a complete restore test.

A restore rehearsal must use a separately initialised PostgreSQL cluster (different system identifier), an isolated network with no production route or production credentials, a dedicated lab account with permission to create a database, and an encrypted private scratch directory with enough space to duplicate the dump. Do not restore an untrusted dump; a dump may execute database code. A lab account must not be a superuser. The command refuses existing database names by relying on `createdb` failing; it never drops a database, even after failure. An unsuccessful rehearsal can leave an empty or partially configured lab database; review and remove it manually if authorised. Do not start restored workers/collectors or external integrations. The tool verifies basic table counts, not equality to an authoritative source snapshot or full portal operation. Record application checks separately.

## Configuration

Use private files owned by the backup or lab account (0600), private directories (0700), and trusted CA certificates. Example libpq service file (replace all values):

```ini
[dmo_source]
host=pg-source.example.internal
port=5432
dbname=datamanone
user=dmo_backup
sslmode=verify-full
sslrootcert=/etc/datamanone/backup/db-ca.crt

[dmo_standby]
host=pg-standby.example.internal
port=5432
dbname=datamanone
user=dmo_probe
sslmode=verify-full
sslrootcert=/etc/datamanone/backup/db-ca.crt
```

The lab must have its **own** service/pgpass files containing only lab credentials, with a `dmo_lab` profile targeting a maintenance database. The lab account needs permission to create new databases and access the restored tables. The probe uses `pg_control_system()`; an administrator must explicitly grant EXECUTE on this function to narrowly scoped probe/backup/lab roles where needed. Backup requires read permissions on the full database contents and appropriate sequence privileges. Use known verified cluster identifiers from the DBA, not an identifier learned from an untrusted endpoint. Direct per-node TLS endpoints are required; load balancers, pooled endpoints and address translation that prevent direct connections are not supported. The tool pins the observed address for the subsequent backup/restore operations, but does not guarantee atomic identity across separate sessions. Do not repoint or recycle lab addresses during a drill. No passwords are passed as CLI arguments. Configure the password file using libpq's standard format, with appropriate entries for the lab database name. Source and lab profiles should use trusted operator-managed settings only. POSIX file permissions are checked; Windows ACL verification is not implemented.

Generate an operator-controlled signing key on a protected host, e.g. using OpenSSL (restrict permissions first):

```bash
umask 077
openssl genpkey -algorithm ED25519 -out signing.key
openssl pkey -in signing.key -pubout -out verify.pem
```

Keep the unencrypted private key (required by this unattended utility) in protected storage under the dedicated account; securely distribute the public verification key out of band. Never place keys or backups in the source repository. Key custody and rotation remain operator responsibilities.

## Create and verify signed backup

```bash
python -m operations.recovery --service-file /secure/source-service.conf --pass-file /secure/source.pgpass \
  backup --service dmo_source --cluster YOUR_VERIFIED_SOURCE_ID \
  --out /secure/backups --key /secure/signing.key
python -m operations.recovery verify --bundle /secure/backups/YOUR_BUNDLE_DIRECTORY \
  --public-key /secure/verify.pem
```

The bundle contains `database.dump`, `manifest.json` and `manifest.sig`. The manifest includes the cluster identity, times, file size and SHA-256. A writable source is checked before and after pg_dump, and the signed bundle is published by a directory rename only after completion. This is a logical backup; WAL, cluster-wide roles, tablespaces, external services, encryption keys and object archives need independent backup. The before/after identity checks cannot detect every transient failover. Publication is not an immutable archive or a power-loss durability guarantee.

The prior shell wrappers now require the RC7 variables. `deploy/enterprise/backup-settings.example.txt` and the backup systemd service/timer provide a starting point for daily backups (02:00 host local time plus jitter). Adapt paths and account, provision encrypted storage, ensure the dedicated account can read its private files, validate with systemd, and enable on only the designated backup host. The timer does not coordinate multiple hosts, prune old bundles, or upload them to remote storage. Monitor backup freshness and available space independently.

## Read-only topology observation

```bash
python -m operations.recovery --service-file /secure/source-service.conf --pass-file /secure/source.pgpass \
  --timeout 15 topology --services dmo_source dmo_standby --cluster YOUR_VERIFIED_SOURCE_ID
```

The command identifies missing nodes, foreign clusters, duplicate endpoint observations, no writable primary and possible split brain (multiple non-recovery nodes). Only a complete observation with one writable primary returns success. Probes are sequential and do not prove quorum, fencing, replication lag or sustained availability. No promotion, fencing or automatic transaction replay is performed. Continue to use an externally managed HA cluster and test its failover under an approved lab runbook.

## Restore rehearsal

On the isolated lab host:

```bash
python -m operations.recovery --service-file /secure/lab-service.conf --pass-file /secure/lab.pgpass \
  restore-lab --service dmo_lab --lab-cluster YOUR_VERIFIED_LAB_ID \
  --database dmo_restore_trial_01 --bundle /secure/backups/YOUR_BUNDLE_DIRECTORY \
  --public-key /secure/verify.pem --scratch /secure/lab-scratch \
  --evidence /secure/lab-evidence.json
```

The signed backup is copied to private staging, verified, and restored with `--single-transaction --exit-on-error --no-owner --no-privileges`. Source and lab cluster identifiers must differ. Target must be a writable same-or-newer major version. The evidence JSON records observed target, checksum, table counts and elapsed restore/validation time. This is not a measured full recovery time objective (RTO) or recovery point objective (RPO). New evidence path required. On failure it records a failure class, not sensitive database error output. Review errors with authorised tools. No automatic cleanup of failed databases. Validate Django migrations, access control, login, archive and report availability using the isolated restored environment before relying on recovery.

## Remaining acceptance gates

Live PostgreSQL backup/restore, actual multi-node failover/fencing, physical PITR, recovery of other infrastructure, encrypted off-site storage, application validation, load testing, independent VAPT and signed release trust are not verified. See FEATURE_STATUS.md and VALIDATION.md. All features remain available in the single GPL-3.0 edition.
