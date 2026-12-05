# Enterprise modules — v0.2 development release

Every capability is included in the same GPL-3.0 source tree. Optional infrastructure is configured by the operator; no licence gates. Do not deploy against confidential production systems before live integration, load, security and recovery testing.

## Upgrade from v0.1

Back up database, environment, agent spool and configuration; restore a copy into an isolated test environment first. Stop web/maintenance/worker processes, replace code (not data or secrets), activate the existing virtual environment, then:

```sh
python -m pip install -r requirements.txt
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate --plan
python manage.py migrate
python manage.py test dam
python -m unittest discover -s tests -v
python manage.py collectstatic --noinput
```

Use the existing `DMO_DEBUG` and database environment settings. Migration `0002_delivery` adds a durable delivery queue. This migration was authored without a working Django installation in the build environment; validate drift and migration behavior before using a real database. Never delete existing migrations to resolve discrepancies. Existing events and users are preserved by the additive migration. Default local settings require no external services.

## Audit adapters

Use the same `agent.collector` service with one asset and scoped token per source. All adapters consume UTF-8 JSON Lines. Use vendor-supported audit export tooling or a DBA-managed read-only scheduled export to produce these shapes; use stable files, append complete lines, and avoid re-exporting overlapping records because source IDs are derived from file position/content. Timestamps must include timezone offsets (UTC recommended). Raw query and bind values are not sent to the portal. Adapter coverage is intentionally narrow and uncertain execution results remain unknown.

| Format | Source and required projection |
|---|---|
| `oracle-json` | Unified audit trail export: `EVENT_TIMESTAMP_UTC` (ISO8601 +00:00), `DBUSERNAME`, `ACTION_NAME`, `OBJECT_SCHEMA`, `OBJECT_NAME`, `SESSIONID`, `RETURN_CODE` integer, `CLIENT_PROGRAM_NAME` |
| `sqlserver-json` | SQL Server Audit export: `event_time` (ISO8601 +00:00), `action_name` (mapped from audit action ID), `succeeded` JSON boolean, `session_server_principal_name`, `database_name`, `schema_name`, `object_name`, `client_ip`, `session_id`, `application_name` |
| `mongo-json` | MongoDB audit JSON, `ts`, `atype`, `users`, `remote`, `param` (command/namespace only), `result`. Authorization is not proof of execution. |
| `mariadb-json` | MariaDB server_audit export normalized to JSON: `timestamp`, `username`, `database`, `connectionid`, `operation`, `object` (READ/WRITE objects only), `retcode` integer. Query operation may be unknown. |
| `clickhouse-json` | `system.query_log` export: `event_time`, `type`, `query_kind`, `user`, `current_database`, `query_id`, `address`, `result_rows` integer. Only QueryFinish supplies result rows. |

Use `normalized` for unsupported engine exports. Native audit features may require vendor licences or particular server versions. Source configuration, direct scheduled database polling and real vendor log format validation are not supplied. Synthetic fixtures are in `tests/test_enterprise.py`.

## PDF/Excel reports

Use the new PDF/Excel links on the existing Activity, Sessions, Alerts, Incidents, Findings, Classification, Compliance and Audit pages. Tenant/role scoping and search filters are applied. Excel is limited to 10,000 records; PDF to 500. PDF text is truncated per cell and uses a basic Latin font; use Excel for complete Unicode metadata. Formula-like spreadsheet values are neutralized. Report export is audited.

## Native PostgreSQL firewall and masking plan

Organisation administrators can open **Native database protection**. Enter a source table, a dedicated protected schema, new view name, dedicated reader role, and a JSON column mapping such as `{"record_id":"pass","email":"redact","secret":"null"}`. Download/copy the generated SQL for DBA review. It creates a security-barrier view, grants read access to that view and revokes direct table grants for the reader. Redact/null results are text-typed; do not assume the original schema types are preserved.

This is NOT a transparent wire-protocol firewall or automated deployment tool. The DBA must create an isolated reader role (no elevated privileges, ownership, inherited grants or PUBLIC access to the source), ensure protected schema is owned by the trusted view owner, review column grants and all role memberships, and verify permissions using the actual reader login. Existing PUBLIC grants, ownership, inherited roles, alternate views and functions can bypass direct grant revocation. Enforce network restrictions, read-only role and least privilege independently. No automatic changes to a production database are made. Views expose only selected columns, but row-level restrictions are not automatically generated. PostgreSQL RLS can be added by the DBA. Native privileges and views actually enforce access and masking **after correct installation**; the generator is not a query-blocking proxy.

### Optional named-query HTTP gateway

Set `DMO_QUERY_CATALOG` to a trusted deployment-owned JSON catalogue (example in `deploy/enterprise/query-catalog.example.json`). Each query is assigned an organisation ID and allowed portal roles, a DSN environment variable, parameter names, an explicit output schema, max rows, and DBA-approved parameterized SQL. Use a distinct restricted TLS DB login per catalogue scope, not a general DBA account. Use masked views only when appropriate. Query must be read-only, bounded at database level, and reviewed for side effects (functions, foreign data wrappers, RLS, etc.). Portal authenticated clients POST JSON to `/enterprise/query/masked_records/` with the standard Django session cookie and CSRF header. Example body `{"record_id":42}`. Unknown query IDs and mismatched organisation/roles are denied before DB connection. Never accept SQL from an external client. Result schema/size checked, read-only transaction, query timeout, audit of attempted/denied/completed requests. Raw parameters and result values are not logged by DataManOne, but the source database may log them. Existing application clients must explicitly integrate this HTTP endpoint; it is not PostgreSQL/MySQL native protocol compatible. Rate limiting at trusted ingress is still required.

## Identity integration (LDAP / AD / OIDC / SAML / MFA)

Optional SSO-only mode consumes short-lived RS256 JWT assertions from an external identity gateway. It verifies issuer, audience, expiry, issue time, signature, a configured MFA assurance (`acr`), and a pre-provisioned immutable subject-to-local-username mapping. The identity system must actually enforce MFA and issue the configured claim; merely adding an `acr` claim is not MFA. Map subjects to existing active Django users, assign memberships in portal/admin. Do not map email addresses, accept roles from JWT, or auto-provision. Restrict permissions on mapping and key files, rotate signing keys in a coordinated manner, and issue short-lived tokens. SSO mode replaces local password login (including admin), except scoped collector bearer endpoints. Browser login redirects and global IdP logout belong to the gateway; signing out of the app alone does not end the upstream SSO session.

Use an organisation-managed identity provider (e.g. Keycloak) with LDAP/AD federation, OIDC clients and SAML identity brokering. Deploy a trusted authenticating reverse proxy that obtains a signed JWT assertion from that provider, authenticates each request, and replaces `X-DMO-Identity` with the verified gateway token. Never allow callers to choose that forwarded header; bind gunicorn to loopback/private network and firewall all direct access. Configure `DMO_SSO_*` from `deploy/env.example`. Provide no IdP credentials in this repo. This is a JWT gateway integration, not built-in LDAP bind, SAML SP metadata/ACS, OIDC authorization-code client or local TOTP enrolment. External IdP configuration and end-to-end MFA/session tests are mandatory before enabling. Without SSO mode, legacy local password authentication remains and has no new local MFA.

## Durable delivery, ClickHouse, Kafka and SIEM

`DMO_SINKS=clickhouse,kafka,syslog` enables selected outbound sinks for NEW events. A Delivery row is inserted in the same DB transaction as event ingestion. The worker locks one delivery at a time; PostgreSQL SKIP LOCKED supports multiple workers. Retry uses exponential delay; disabling a sink retains its pending jobs. At-least-once semantics; if a worker dies after transmission but before DB commit, the same stable `event_id` may be delivered again. No exactly-once promise. Syslog TLS verifies receiver hostname, but socket send success is not proof that the SIEM durably stored an event. Kafka uses TLS with client certificates and broker acknowledgement. The standard collector API still commits synchronously to PostgreSQL; Kafka is an outbound stream, not the primary ingestion bus. ClickHouse is an analytical mirror, not the portal query backend. Source event metadata is forwarded, including identifiers; obtain appropriate data-governance approval before enabling any sink.

1. Provision a dedicated ClickHouse database/table using `deploy/enterprise/clickhouse.sql` and an INSERT-only user. Use HTTPS with trusted CA. Query with `FINAL` for logical deduplication. Apply appropriate access policies; never give direct mirror access to untrusted tenants.
2. Provision Kafka brokers, TLS client identity, topic and producer ACL; set `DMO_KAFKA_*`. Install `requirements-distributed.txt`.
3. Provision SIEM receiver accepting RFC5424 messages via RFC5425 octet-counted TLS. Configure `DMO_SYSLOG_*` and enable relevant detections at receiver. This generic forwarding is not a vendor-certified integration.
4. Configure the variables in `deploy/env.example`; restart portal and workers. Run `python manage.py dmo_deliver --limit 100` manually or with Celery. Test using synthetic events first. Use a private, authenticated TLS Valkey/Redis broker for Celery; do not expose it publicly. For async operation install distributed requirements, configure `DMO_CELERY_BROKER`, install worker and beat systemd units under `deploy/enterprise/`, and enable the services. Only one Beat instance should be active. Keep one instance of the original maintenance command for notification and purge, and use PostgreSQL for concurrent deliveries; SQLite is local only. Monitor pending jobs and retry attempts, disk growth, sink failures and replication lag.

Pending deliveries block event purge. Delivered mirrors are independently governed; deletion and legal hold are not automatically propagated to external sinks. Align their retention with the organisation's policy and legal holds. Historical data is not automatically backfilled.

## Signed archive

Use Ed25519 key files held separately from audit storage. Example development key creation (use secured key management in production):

```sh
umask 077
openssl genpkey -algorithm ED25519 -out signer.pem
openssl pkey -in signer.pem -pubout -out verifier.pem
python manage.py dmo_archive --org 1 --key signer.pem --output batch-001.json
python manage.py dmo_archive --verify batch-001.json --key verifier.pem --org 1
```

Command returns `last` event ID and hash. Next batch uses `--after LAST --previous HASH` and a NEW output file. Verify each batch with the trusted expected previous hash and scope. Store a trusted checkpoint of last expected hash/event ID separately. The exporter signs canonical JSON with SHA-256 content hash; existing files are never overwritten. Concurrent uncommitted insert IDs can cause gaps if incremental export is run while ingest is active; use quiesced consistent snapshots for completeness and reconcile source counts. Signature verification detects alteration, not silent deletion or omitted events without independently tracked manifests. Files are not encrypted or immutable by default; protect them in encrypted external WORM/object-lock storage with independently managed retention and legal hold. This package does not provision or certify object-lock storage. Archive export does not delete events, and original retention does not require archive verification automatically: keep automatic purge disabled until the archive/retention workflow has been validated.

## Add-on SDK

Install only reviewed trusted packages into the server environment. Python entry point group `datamanone.detectors` maps a name to a callable receiving read-only normalized event metadata. Return a list of `{key,title,severity}` dicts or `None`. Example:

```toml
[project.entry-points."datamanone.detectors"]
example_detector = "my_addon:detect"
```

```python
def detect(event):
    if event['operation']=='DROP TABLE':
        return [{'key':'ddl','title':'DDL detected','severity':'high'}]
    return []
```

Set `DMO_PLUGINS=example_detector`, restart and enable/disable it per organisation on Add-ons. Add-ons are trusted executable code, not sandboxed. Failure aborts the event transaction so the collector retries; review performance, data access, and output for confidential information. No arbitrary package upload, automatic downloads or paid extensions.

## High availability and recovery

Native deployment templates are supplied, not a turnkey HA cluster. Run multiple stateless web nodes behind a TLS load balancer, using the same Django secret and shared PostgreSQL session/database state, static files and identical release/configuration. Run multiple delivery workers with PostgreSQL row locking; single Beat and maintenance leader. Provision monitored HA PostgreSQL with backups/PITR, a redundant broker and ClickHouse/Kafka if selected, external TLS identity gateway and independent audit archive. Failover, split-brain fencing, key rotation, monitoring and replicated storage depend on the infrastructure. Use vendor-supported tools and validate recovery time/point objectives. Use `deploy/enterprise/backup.sh` with protected libpq service/pgpass credentials and encrypted independent backup volume. `restore-lab.sh` checks SHA256 and restores into a NEW `dmo_restore_*` database; use isolated credentials. These scripts cover PostgreSQL only. Separately back up broker/config, identity, secrets, ClickHouse/Kafka, signing/verifying keys, agent spool and archives as required. Restore rehearsals remain mandatory. No automated failover controller or Kubernetes operator is included.

**RC7 note:** The backup and restore scripts now require signed bundles and separate cluster identity validation. Use [RC7_UPGRADE.md](RC7_UPGRADE.md) for the current commands; the older examples above are superseded.
