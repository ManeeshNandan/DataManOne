# v0.3 upgrade and operational setup

## Existing v0.2 installation

Keep the original environment settings, database, agents' spool files and backups. Upgrade against a restored test instance first. Stop web and worker processes, install updated source, then:

```bash
pip install -r requirements.txt
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate --plan
python manage.py migrate
python manage.py collectstatic --noinput
python manage.py test dam
python -m unittest discover -s tests -v
```

Migrations 0003–0005 introduce metadata snapshots, access review and policy revision records, MFA state, shared rate limits, archive receipts and extra asset types. Migration drift check is mandatory: the migrations were authored from model declarations without Django installed. A fresh install uses the instructions in README.md.

## Metadata collection and governance

On the authorized PostgreSQL agent host, install `requirements-agent.txt`. Provision a restricted metadata reader and verified TLS DSN through `DMO_INVENTORY_DSN`; use the already enrolled `DMO_AGENT_TOKEN`. Run:

```bash
python -m agent.native_inventory --server https://security.example.org --interval 300
```

The collector reads visible schema metadata, accounts, grants, selected settings and point-in-time sessions. It never retrieves query strings or data rows. A snapshot exceeding 5000 records is marked incomplete; even a complete snapshot covers only objects visible to that account. The inventory portal shows schema deltas, findings and live-at-capture sessions. Use distinct collectors/credentials per asset. Use the existing pgAudit collector for historical SQL audit events. The access governance workflow records approvals and expiries, **does not grant or revoke database privileges**. DBA must enforce them. The local `agent.cancel_session` command is an optional DBA-only cancellation tool with a separate least-privilege `DMO_CANCEL_DSN`; verify the exact PID/backend_start and confirm. Never expose that credential to the portal or untrusted users.

For approved IP/port reachability inventory, create a local JSON list of objects `{ "name":"lab", "address":"127.0.0.1", "engine":"postgresql", "port":5432 }`, then `python -m agent.discovery allowlist.json --confirm-authorized`. This returns JSON and does not scan CIDRs or infer database identity. Review before registration.

## Native audit polling

Install the necessary optional source driver from `requirements-native.txt`. The poller supports fixed metadata projections for `oracle-json`, `sqlserver-json`, `clickhouse-json`. Configure a verified encrypted audit-reader connection (Oracle TCPS with certificate verification, SQL Server ODBC encryption and TrustServerCertificate=no, ClickHouse verified HTTPS). See the module's environment-variable names. Oracle permissions must be restricted to required audit data. SQL Server `DMO_SQLSERVER_AUDIT_GLOB` must be a DBA-reviewed audit-file path; access requirements depend on engine version. ClickHouse must enable query_log. Do not grant admin credentials to collectors.

```bash
python -m agent.poll_audit --kind clickhouse-json --source lab-ch-01 \
  --checkpoint /var/lib/datamanone-agent/ch.json \
  --start 2026-01-01T00:00:00Z --window 60 --lag 120 --overlap 30 \
  --server https://security.example.org
```

Use a real, recent audit start time, stable unique source labels, separate checkpoint files and one process per checkpoint. Windows overlap and deterministic source IDs support retry deduplication; late source records outside overlap may be missed. Too-busy windows stop without advancing: narrow the window/overlap, inspect source retention and alert on lag. SQL Server and Oracle fixed queries are not live-tested. `agent.redis_acl --source lab-redis --interval 30` uses `DMO_REDIS_SOURCE_URL` (rediss://) and only reads Redis 7+ aggregated ACL-denial metadata. This cannot capture successful commands or guarantee every denied attempt; do not reset ACL LOG. Existing file adapters and normalized JSONL remain supported.

## Identity and transport

- Local MFA: set `DMO_LOCAL_MFA=1` and securely provision a Fernet key as `DMO_MFA_KEY`. Generate offline using `python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`. Protect backups and do not print the key in logs. Existing users enroll at first authenticated login; arrange a controlled rollout to avoid hostile enrollment if credentials are compromised. Save recovery codes offline. Do not disable MFA after enrollment as a recovery shortcut. Local reset workflow is not shipped. Preserve Django SECRET_KEY (recovery code hashing) and MFA encryption key.
- LDAP: install `requirements-identity.txt`; configure `DMO_LDAP_ENABLED=1`, `DMO_LDAP_HOST`, `DMO_LDAP_PORT`, `DMO_LDAP_CA`, `DMO_LDAP_BIND_DN`, `DMO_LDAP_BIND_PASSWORD`, `DMO_LDAP_BASE`, `DMO_LDAP_USERNAME_ATTR`. Only existing active local accounts can sign in; local membership governs access. Restrict `DMO_LDAP_BREAKGLASS` to explicit emergency superusers. Test in a lab before enabling. External JWT SSO remains available as a separate identity profile; do not combine its MFA with local MFA. Direct SAML/OIDC clients are not supplied.
- Agent mTLS: configure optional client certificates in Nginx (`ssl_client_certificate`, `ssl_verify_client optional`) and always overwrite `X-DMO-MTLS` and `X-Real-IP`; keep the origin inaccessible except through trusted proxy. Set `DMO_REQUIRE_AGENT_MTLS=1`; agent `DMO_AGENT_CERT` / `DMO_AGENT_KEY` load a cert chain. Bearer tokens still bind agents to assets; certificates are not yet bound to individual agent identities. Token rotation is available to organisation admins and invalidates the old token immediately.
- Local vault: `python -m governance.vault /protected/agent.vault set DMO_AGENT_TOKEN` prompts for a secret. Set `DMO_VAULT_KEY` securely; `agent.with_vault` launches supported agent modules without printing values. Manual `rotate` uses `DMO_VAULT_NEW_KEY`. This is not a replacement for a managed vault or secure key service. Avoid concurrent edits and back up the encrypted bundle and key separately.

## Distributed services, masking and archives

Existing optional `requirements-distributed.txt` and outbox configuration remain. Provision TLS Kafka ACLs: each ingress topic must accept only the corresponding authorized producer and the consumer identity must have read access. Configure `DMO_KAFKA_INGRESS_MAP` as a protected JSON map `{ "dmo.ingress.agent-a":"<agent public UUID>" }`, distinct from outbound `DMO_KAFKA_TOPIC`. Run `python manage.py dmo_consume`. Messages are normalized event objects or batches, without client-chosen tenant IDs. Bad messages stop without committing; quarantine/review operationally. PostgreSQL is authoritative. For ClickHouse mirror, configure read-only `DMO_CH_READ_USER` and `DMO_CH_READ_PASSWORD`, plus original HTTPS endpoint; use the Analytical mirror menu. Queries bind tenant IDs and search terms; mirror can lag.

For approved-query gateway output masks, add `masking` to a reviewed query catalogue entry, e.g. `{ "patient_name": { "admin":"pass", "default":"redact" }, "identifier":"hmac" }`. For keyed pseudonymization set `DMO_MASK_KEY` to a protected >=32-byte key. Output may change types; source authorization and SQL template safety remain essential. Native clients can bypass this gateway unless independent DB privileges/network policy prevent it. No transparent firewall is implemented.

Install `requirements-archive.txt` for S3-compatible Object Lock. Use an immutable bucket provisioned by storage administrators, versioning and Object Lock enabled. Configure `DMO_WORM_BUCKET`, optional verified HTTPS `DMO_WORM_ENDPOINT` and trusted CA. Credentials must be scoped to PutObject and necessary version/retention/checksum/hold verification; use separate signer key, secure permissions and IAM restrictions. Run:

```bash
python manage.py dmo_archive_pending --org 1 --key /protected/signing.pem --days 365 --limit 1000
```

This signs unarchived events and records a receipt only after object version, checksum, compliance retention and requested legal hold verification. Repeat on a scheduler with one command per organisation. A crash after upload before DB commit can create an orphan immutable version; reconcile independently. S3-compatible providers must implement required checksums and Object Lock APIs, otherwise command fails closed. Existing receipts are not retroactively set to hold when an organisation hold changes; storage admins must propagate holds separately. Never remove an external legal hold automatically. Retention now requires a current immutable receipt and no external deliveries; if sinks configured, destructive purge is disabled. This is deliberately conservative. Unarchived records grow until verified archive infrastructure exists. `dmo_worm` can upload prior signed bundles but does not create per-event purge receipts. `dmo_archive` remains for manual export/verification.

## Incident workflows and analytics

Enable `auto_triage` in Add-ons and schedule `python manage.py dmo_triage`; it creates investigation cases only, no automatic database actions. Enable `seasonal_volume` for historical same weekday/hour anomaly detection. Review data volumes, false positives and UTC time boundaries. `engine.behaviour.isolation_score` is a standalone optional local model function (install `requirements-analytics.txt`), not an integrated training service. Configure honeytokens only for existing authorised decoy objects. DLP alerts depend on actual row-count audit metadata; unknown counts are not guessed. Policy restore creates a new revision with the previous configuration. Use analyst evidence references, not secret contents. Reports accept UTC `from=YYYY-MM-DD`/`to=YYYY-MM-DD` for activity/sessions; PDF and XLSX `page=N` select batches (500/10000 rows), CSV streams all matched records, not a transactional snapshot.

## Deployment and validation

Native development: `bash deploy/install-local.sh`; production native Nginx/Gunicorn/systemd examples remain. The Dockerfile and Kubernetes manifest are templates: provide separate static serving, migrations job, trusted ingress/network policies, real secrets, PostgreSQL, Kafka, storage, and health configuration. Metrics are aggregate-only, bearer protected using a 32+ character `DMO_METRICS_TOKEN`; configure Prometheus examples on an internal network. `health/ready/` only verifies database connectivity, not migration or collector correctness. External HA/failover, backups and restores must be provisioned and tested; no turnkey automatic failover. See FEATURE_STATUS.md for the unimplemented features and security limitations. Run VAPT and real integration/load tests before deployment.
