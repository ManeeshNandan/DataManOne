# DataManOne v0.4 setup and upgrade

Single GPL-3.0 edition. Preserve v0.3 database, environment, credentials, archive keys and spool. Back up and test a restored lab copy. No production-readiness claim.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export DMO_DEBUG=1  # development only; unset in production
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate --plan
python manage.py migrate
python manage.py test dam
python -m unittest discover -s tests -v
python manage.py createsuperuser # new installation only
python manage.py demo_data # synthetic data, development only
python manage.py runserver
```

Migration 0006 adds one-time identity challenges. Apply migrations only after review. Production PostgreSQL, TLS, identity and reverse-proxy settings remain required. No new dependencies required for core install. Optional `requirements-identity.txt` adds python3-saml; `requirements-more-databases.txt` adds PyMySQL and Cassandra driver. `requirements-distributed.txt` includes Kafka.

## Restricted PostgreSQL native-client gateway

`python -m wire.postgres --catalog /etc/datamanone/wire-catalog.json --cert /etc/datamanone/server.pem --key /etc/datamanone/server.key --ca /etc/datamanone/client-ca.pem` starts a local listener at 127.0.0.1:6433. Use the supplied example catalog, restricted file permissions, exact client certificate SHA-256 fingerprints and explicit identities per tenant. Set each `DMO_WIRE_DSN_*` to a restricted PostgreSQL role with server certificate validation and only SELECT on approved objects. Every allowed SQL text is reviewed and configured by the DBA; no user SQL generation or parameter substitution. All result columns are emitted as PostgreSQL text type, including masked values. For psql use `sslmode=verify-full gssencmode=disable`, a trusted CA and the mapped client certificate/key. Run only explicitly listed queries, not interactive metadata commands. mTLS is mandatory. Revoke network access to the backend for managed clients; direct connections are outside enforcement. Frontend extended query protocol, transactions, COPY, cancel messages, pooled driver initialization, arbitrary SQL and PostgreSQL protocol transparency are deliberately not supported. Gateway stdout contains normalized access metadata only; collect a protected JSONL log with the existing normalized collector. Backend test used a mocked executor, not a live PostgreSQL database. Use a separate service and independently test every approved query. Do not use this as an in-place production proxy.

## Access leases

Provision a dedicated target database role with only the necessary membership administration rights and `dmo_lease.leases` ledger ownership. Review the exact role's grants and inherited permissions (including PUBLIC). Install `deploy/enterprise/lease-ledger.sql` once under this restricted role. Keep `DMO_LEASE_INSTANCE` stable and unique. Use the sample catalog to map DataManOne asset PK, requested_access label and eligible accounts to a DBA-approved restricted NOLOGIN role; set target DSNs with `sslmode=verify-full`. Do not modify catalog mappings while leases are outstanding. Run `python manage.py dmo_leases` every minute, and separately run `python -m agent.expire_leases` on each target with `DMO_LOCAL_LEASE_DSN` and independent scheduling. Both supplied systemd timers must be tested. Existing effective membership is not taken over; overlapping leases are refused. Grant/ledger and revoke/ledger are transactional on the target. Portal database and target are not a distributed atomic transaction; reconcile after errors, monitor expiry and inspect target ledger. A disconnected or stopped expiry worker cannot promise exact expiry. No arbitrary SQL, no automatic user creation, no granting privileged roles. Do not share managed roles with manual grants. PostgreSQL version-specific membership permissions and actual effect of revocation in active sessions need validation.

## Direct identity integrations

OIDC: configure pinned HTTPS authorization/token endpoints, issuer, client id/secret, redirect URL, pinned RSA public key, explicit subject-to-local-username mapping and required MFA ACR. Code flow uses S256 PKCE, nonce, state and one-time challenge, checks issuer/audience/azp/auth_time/acr. Key rotation is manual, and callback URL query logging must be disabled at every proxy. Local password login remains enabled unless explicitly controlled by separate authentication configuration; this is not SSO-only mode. If local MFA is enabled it is still required. Configure HTTPS, secure session cookies, trusted proxy and correct IdP callback before testing.

SAML: install optional identity dependencies. Use a strict python3-saml configuration with SP entityID, HTTPS ACS at `/accounts/saml/acs/`, pinned IdP SSO URL and certificate, `strict: true`, `debug: false`, `security.wantMessagesSigned: true`, `wantAssertionsSigned: true`, `rejectUnsolicitedResponsesWithInResponseTo: true`, `rejectDeprecatedAlgorithm: true`, `requestedAuthnContext: [<your verified MFA context>]`, `requestedAuthnContextComparison: exact`, and `failOnAuthnContextMismatch: true`. Configure IdP to sign both response and assertion and honour requested context. Map NameID to an existing local account; use persistent identifiers only. RelayState and a short-lived secure browser cookie bind the one-time request. Validate the precise installed library version against its docs and test signature, replay, destination, issuer, time, authentication context and logout behaviour. Neither IdP was available here. SAML SLO, OIDC logout and automatic signing key discovery/rotation are not supplied.

## Dependency lineage and local assistant

The PostgreSQL native inventory collector includes a dependencies snapshot of visible view dependencies and foreign keys. Use the new Data lineage menu to choose a snapshot and optionally explore one connected component. This is object-level dependency evidence, not runtime data movement or column lineage. The local analyst assistant parses constrained plain-language phrases and queries tenant-scoped ORM fields only; no general-purpose LLM or generated SQL. Example: `failed logins and last 24 hours`.

## Additional inventory and search

Use `python -m agent.multi_inventory --engine sqlite --database lab --server https://...` with DMO_SQLITE_PATH, token and CA. For MySQL/MariaDB use DMO_SOURCE_HOST/PORT/USER/PASSWORD/CA; for CockroachDB DMO_CRDB_DSN; for Db2 DMO_DB2_DSN/SCHEMA (TLS verified in the DSN); for Cassandra DMO_SOURCE_HOST/PORT/USER/PASSWORD/CA. These are bounded metadata collectors, not audit collectors. Validate drivers/permissions, especially Cassandra and Db2. Set `DMO_ACTIVITY_SEARCH_BACKEND=clickhouse` to route the Activity explorer menu to existing analytical search for authorised analyst/admin/auditor roles. Explicit `?backend=postgresql` opens authoritative history. ClickHouse search returns latest 100 matches and may lag; PostgreSQL remains authoritative for reporting, retention and incident investigation.

Use `agent.collector --kafka` with a per-agent topic and broker TLS credentials. Broker ack is not consumer ack; monitor ingress backlog and configure ACLs, replication, durable retention and consumer error handling. Heartbeat still uses HTTPS.

## Certificate binding, signed staging and archives

When using a loopback-only origin and Nginx that overwrites `X-DMO-MTLS` and `X-DMO-Cert`, set DMO_TRUST_PROXY=1, DMO_REQUIRE_AGENT_MTLS=1 and DMO_AGENT_CERT_MAP to JSON mapping agent public UUID to a list of SHA-256 client cert fingerprints. Two fingerprints may overlap for controlled rotation. Separate CA issuance/revocation remains external. Use `python -m agent.trust --package ... --manifest ... --signature ... --public-key ... --current-version 0.3.0 --stage-dir ...` for Ed25519-signed manifest verification and downgrade rejection. Manifest JSON requires version, sha256, size, filename (`datamanone-agent-<version>.zip`); signature is base64 over exact manifest bytes. Staging never extracts or executes the package; installer approval and distribution/signing infrastructure remain external. `python -m enterprise.verify_chain --key ... --scope 1 --head <independently retained trusted digest> first.json second.json` checks the ordered archive chain, duplicate event IDs and expected head. This does not establish that unarchived events were collected or guarantee object-store immutability by itself.

## Deployment

Helm chart `deploy/helm/datamanone` deploys replicated stateless web pods only, with external DB and secrets. Provision trusted ingress, static files, readiness, shared DB sessions and separate migration/job services. This is not automatic DB/Kafka/ClickHouse failover. `deploy/build-wheelhouse.sh` on a matching connected machine generates a wheelhouse and checksums; transfer securely and use `deploy/install-offline.sh`. No wheel binaries supplied and no offline installation was tested. `prefers-color-scheme` adds OS-dependent light theme. Use existing native systemd configuration and optional Docker/Helm assets. Review the exact service privilege/account names for your deployment.

## Production validation gates

See FEATURE_STATUS.md and VALIDATION.md. Run migrations, Django tests, per-engine fixture/live tests, authentication and tenant-isolation tests, network and application security assessment, restore drill and load/HA tests. Do not deploy to real sensitive data before these gates pass.
