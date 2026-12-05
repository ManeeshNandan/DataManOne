# v0.9 operations, HA and retention safety

## Upgrade
Back up the database, archive verification keys, MFA keys, tokens, configurations and collector spools. Test a restored copy, stop workers and web instances, deploy source, install requirements, run `manage.py check`, `makemigrations --check --dry-run`, `migrate --plan`, `migrate`, `test dam`, `collectstatic --noinput`. No new migration in v0.9. Restart only after validation. Do not run demo_data in production.

## PostgreSQL high availability
Provision an external PostgreSQL cluster with a single writable primary, verified server certificates, replication, promotion and fencing managed by an operator-approved cluster manager (e.g. Patroni or managed PostgreSQL). This release selects a writable host but does not promote or fence nodes. Do not list independent writable databases. Example private environment (use actual names):

```
DMO_DB_HOST=pg1.example.internal,pg2.example.internal
DMO_DB_PORT=5432
DMO_DB_SSLMODE=verify-full
DMO_DB_SSLROOTCERT=/etc/datamanone/db-ca.pem
DMO_DB_CONNECT_TIMEOUT=5
```

A port list may be supplied, one per host. Django checks pooled persistent connections at request boundaries. An in-flight transaction can fail during failover; do not blindly replay writes. Validate acknowledged event recovery and collector deduplication after promotion. Readiness rejects standby and read-only PostgreSQL sessions. Maintenance uses session advisory locks: use direct PostgreSQL connections or session pooling, not transaction pooling for this command. SQLite development requires a single scheduler. External delivery is at least once, not exactly once. A lock cannot prevent split brain; fencing is required.

The existing Kubernetes/Helm web examples now use rolling updates, a disruption budget and restricted service credentials. They are not an entire cluster installer. Supply verified TLS CA mounts, a trusted ingress that overwrites identity headers, external persistent services, network policy restricting access to origins, and separately served static files. Build and test your own image; run migrations as a controlled separate job. Keep shared configuration and signing keys consistent. Reports are stored in PostgreSQL. Test schema compatibility before rolling upgrades.

## Retention safety
`python manage.py dmo_retention_plan` (optional `--org ID`) is read-only. Counts are candidate counts, not deletion guarantees. When enabling local purge, install requirements-archive.txt, configure `DMO_WORM_BUCKET`, optionally `DMO_WORM_ENDPOINT` (HTTPS), `DMO_WORM_CA`, and `DMO_ARCHIVE_VERIFY_KEY` (trusted Ed25519 public key PEM). The object store principal needs read access to exact versions, checksum metadata and retention. Use the same archive signing public key as used for the receipts. For rotated signing keys, keep purge disabled until a key mapping is implemented and validated.

`python manage.py maintenance --purge` is explicitly destructive. Test in a restored lab. It verifies exact immutable versions and signed membership for bounded batches, while holding the organisation lock. Missing or invalid archives cause rollback for that organisation. The default timer still does NOT purge. Legal holds are respected locally. Configured sinks, ClickHouse mirror search, and historical deliveries prevent deletion of affected local records. No automatic deletes or hold propagation to Kafka, ClickHouse, syslog or other copies. Coordinate external retention independently, document each copy, and never remove a delivery receipt to bypass the guard. Object lock retention is not a full records-management system. Keep archived records protected and test restore. Read access and the bucket configuration must be consistent across failover nodes.

## Windows audit collector service (experimental)
Use an all-users Python installation, fixed admin-controlled project directory and a dedicated least-privilege Windows service identity. Install `requirements-windows-agent.txt` with that Python and register the service from the project root using `python -m agent.windows_service --startup manual install`. Copy `deploy/windows/agent.example.json` to `%ProgramData%\DataManOne\agent.json`, set the real endpoint, local log paths, spool, CA and enrolled token. Restrict NTFS ACLs on the config, code, private keys and spool before starting the service; grant read-only audit log access. Set the dedicated service account in Services before start; never run as LocalSystem. The service launches a fixed collector module without shell expansion or credentials in argv, and stops its child on service stop. Configure recovery in SCM only after staging validation. Use the Windows Services console to start/stop/remove or `python -m agent.windows_service remove` to remove. SCM registration and runtime have not been exercised here. For troubleshooting run the normal collector interactively with the same account; service stdout/stderr are suppressed and fatal wrapper errors go to Event Log.

## Production preflight
`python -m operations.setup_config --out server.env` generates private configuration. Load the file with systemd or your approved secret manager, not shell sourcing; run `python -m operations.preflight` in the actual service environment, followed by Django deployment checks. The preflight validates configuration shape and CA file existence, not live TLS or certificates. Provision database, OS accounts, paths, reverse proxy, certificates and worker services separately. Native deployment remains supported; Docker is optional.

## Release gates
The PostgreSQL CI job is supplied, not executed in this build. Run it plus live PostgreSQL failover with fenced promotion, WORM retention/hold verification, Windows SCM installation and stop/recovery, Helm render and rollout, live integrations, load tests, restoration drills and independent security assessment. Do not expose real sensitive production databases until validated.
