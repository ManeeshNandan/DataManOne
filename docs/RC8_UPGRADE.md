# RC8 — native deployment and operational monitoring

Development release candidate only. All RC7 modules remain in the same GPL-3.0 edition. There is no new database migration; migration `0009_retention_decision` is the expected application schema marker. The marker is a readiness guard, not proof of schema integrity. RC8 has not been validated against a real Ubuntu installation or production database.

## 1. Fresh native Ubuntu 24.04 LTS deployment (no Docker)

Use an isolated staging host first. Do not attach confidential production databases. This installer targets a fresh dedicated host, not an existing DataManOne installation, and does not install OS packages, create databases, issue TLS certificates, migrate, start, enable or reload services. It stages an Nginx virtual host (which can become active on a later Nginx reload), systemd units and a root-owned source tree. A staging failure may leave partial files/account; inspect them manually, do not rerun blindly. Existing paths and service account are refused. The supplied units run the application as the dedicated `datamanone` user. Package installation is performed as root from reviewed offline wheels only, not from source distributions. Root operators must verify the release and wheelhouse provenance and keep these inputs in trusted, non-user-writable directories; checksums by themselves do not authenticate publishers.

Install prerequisites explicitly on the lab host (use your organisation's reviewed package versions/mirror):

```sh
sudo apt update
sudo apt install python3 python3-venv nginx openssl ca-certificates postgresql-client
```

Provision an empty PostgreSQL database on a trusted endpoint with TLS `verify-full`, a dedicated non-superuser owner role with schema creation rights for migrations, and a matching CA certificate readable by the application user. No PostgreSQL configuration is changed by the installer. Provision valid HTTPS certificate and private key files for the portal hostname, with the private key restricted to Nginx/root. Configure firewall policy to permit only intended HTTPS access; never expose Gunicorn port 8010 outside the machine. Restrict monitoring and administration to trusted networks. On a shared host, review existing virtual hosts, port assignments and proxy isolation instead of using the fresh installer.

### Prepare a trusted wheelhouse

On a matching Ubuntu/Python version and CPU architecture with package access, outside the source tree:

```sh
python3 -m venv /tmp/dmo-build-venv
/tmp/dmo-build-venv/bin/python -m pip download --only-binary=:all: -r requirements.txt -d /trusted/dmo-wheelhouse
(cd /trusted/dmo-wheelhouse && sha256sum ./*.whl > SHA256SUMS)
python3 -m operations.native_install verify-wheelhouse /trusted/dmo-wheelhouse
```

Review and audit dependencies before moving the wheelhouse to the isolated host. The checker rejects unlisted files, missing files, altered hashes, duplicate entries, symlinks and path traversal. It does not pin dependencies against an independently signed lockfile or establish authenticity. Keep the directory immutable to untrusted users during verification/installation. Optional integration dependencies are not installed by this default native profile; provision and validate them separately.

### Generate configuration and preview

In a trusted virtual environment with cryptography installed, generate a private configuration file outside the source directory. The `--native-nginx` flag sets `DMO_TRUST_PROXY=1` and generates a random metrics token. The default standalone generator remains unchanged. Do not source the resulting file as shell code; systemd reads it as an EnvironmentFile. Preserve MFA and application secret keys securely. Initial MFA enrollment still requires a controlled enrollment window.

```sh
python -m operations.setup_config --native-nginx --out /secure/server.env
python -m operations.native_install bundle --out /secure/dmo-preview \
  --host security.example.org \
  --cert /etc/ssl/certs/dmo-fullchain.pem \
  --key /etc/ssl/private/dmo.key
```

Review the preview files. The default native proxy strips client-supplied identity and mTLS headers; external gateway SSO and mTLS are rejected by the native preflight until a separately reviewed configuration is used. Direct LDAP/OIDC/SAML profiles require their own validation. The existing example Nginx config was updated to strip mTLS headers by default; deployments using mTLS must intentionally configure certificate verification and set the two headers as described in that file.

### Stage files (fresh installations only)

From a root-trusted, verified extracted release directory, after preparing and reviewing all prerequisites:

```sh
sudo bash deploy/stage-native.sh security.example.org \
  /etc/ssl/certs/dmo-fullchain.pem /etc/ssl/private/dmo.key \
  /secure/server.env /trusted/dmo-wheelhouse
```

Staged paths: `/opt/datamanone`, `/etc/datamanone/server.env`, `/etc/nginx/conf.d/datamanone.conf`, `/etc/systemd/system/datamanone*.{service,timer}`. The installer verifies source hashes, checks the offline wheelhouse and runs `nginx -t`; it does not start services, execute migrations or reload Nginx. Source and venv remain root-owned, staticfiles is writable by the application user, and the environment file is root-only. Systemd reads the environment before dropping privileges.

### Explicit schema preparation and startup

Only after confirming a new lab database, verifying TLS access, and reviewing database backup and rollback arrangements:

```sh
sudo systemctl start datamanone-prepare.service
sudo systemctl status datamanone-prepare.service
sudo systemctl start datamanone.service
sudo nginx -t
sudo systemctl reload nginx
```

The preparation service runs preflight, Django deployment checks (errors block; review warnings), migration drift checks, migrations, then static collection. The web unit repeats the native environment checks at start. Do not proceed if any check fails. Create the first superuser interactively with the same protected environment using a transient systemd unit on the lab host:

```sh
sudo systemd-run --wait --pty --collect \
  --property=User=datamanone --property=Group=datamanone \
  --property=WorkingDirectory=/opt/datamanone \
  --property=EnvironmentFile=/etc/datamanone/server.env \
  /opt/datamanone/.venv/bin/python manage.py createsuperuser
```

Perform an actual HTTPS readiness check, complete MFA enrollment securely and review all application functionality before enabling startup. If using the native notification/report timers, configure SMTP and review worker load first; do not duplicate report scheduling with Celery Beat. The maintenance timer does not purge events.

```sh
python -m operations.monitoring --url https://security.example.org/health/ready/
sudo systemctl enable datamanone.service
sudo systemctl enable --now datamanone-maintenance.timer datamanone-reports.timer
```

The installer does not provision agent certificate enrollment, external storage, Kafka, ClickHouse, HA, backups or firewall rules. Refer to earlier release guides for those opt-in integrations. Existing RC7 installations must use a separately reviewed backup/upgrade procedure, not the fresh installer; preserve configuration, data, archive keys, certificates and spool files. No schema change is required for RC8 itself.

## 2. Monitoring and observability

`/health/ready/` requires a writable PostgreSQL connection (SQLite development accepted) and the expected application migration marker. A missing marker or failed query returns HTTP 503. The endpoint exposes no topology or database names. It does not exercise all tables or external integrations.

`/health/metrics/` requires an independent bearer token of at least 32 characters. The native generator creates a random URL-safe token. Metrics are deployment-global aggregates, not tenant-user-accessible data. Give the token only to trusted monitoring operators and restrict access to the endpoint by network. Store the token in a private credentials file for Prometheus (do not pass it on the command line). Use verified HTTPS; no insecure TLS skip options.

13 gauge metrics cover active/recent/stale agents, pending/due/retrying external deliveries, open alerts, queued/running/stalled/failed reports, and pending/retrying notifications. Stale means no heartbeat or last heartbeat older than 5 minutes; stalled report means its lease is missing/expired. Counts are independent queries, not a transactional snapshot. Failed report counts may include historical failures; tune alerting to your workflow. Aggregate database counts can be costly at scale: start with 60-second scrapes, measure query cost and tune the interval/indexes before increasing frequency. A failed scrape returns 503, not misleading zeroes. No database names, SQL, tenant labels or personal identifiers appear in the metrics. Disable metrics by omitting the token if not needed.

- `deploy/monitoring/prometheus.example.yml`: example authenticated TLS scrape; configure your CA if privately issued.
- `deploy/monitoring/alerts.example.yml`: example alerts for unavailable endpoint, stale collectors, stalled/failed reports, pending and retrying deliveries, retrying notifications.
- `deploy/monitoring/grafana-dashboard.json`: importable dashboard template; choose your trusted Prometheus data source. Not runtime-tested against Grafana.

The readiness probe is an operator CLI, not a browser or tenant-facing network scanner. It verifies the certificate and hostname, disables environment proxies and redirects, bounds the response body, requires a strict `{"ready":true}` JSON response and reports only success and elapsed time. A private CA can be provided with `--ca /path/ca.pem`.

Host CPU, RAM, filesystem and systemd unit monitoring still need an independently provisioned node exporter or equivalent. Prometheus/Grafana alert delivery and application-level tracing are not installed automatically. Backup and failover verification remain separate RC7 operations.

## 3. Validation gates

```sh
python -m operations.release verify
python -m operations.validate_release --out ../rc8-validation.json
```

Run the complete gates on a connected disposable lab with the required Django dependencies. See `VALIDATION.md` for actual build-environment results. RC8 is not approved for production or independently security-certified.
