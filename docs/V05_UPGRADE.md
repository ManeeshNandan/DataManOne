# v0.5 Operations and reliability development release

All v0.4 functionality is retained. GPL-3.0, one edition, no paid feature gates. This is not a production-certified release.

## Upgrade
Back up the database, environment configuration, keys, and agents; test using a restored isolated copy. Preserve all existing environment values, especially SECRET_KEY and MFA encryption keys. From the extracted source and activated virtual environment:

```bash
python -m pip install -r requirements.txt
export DMO_DEBUG=1  # development only; never set this in production
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate --plan
python manage.py migrate
python manage.py test dam
python -m unittest discover -s tests -v
```

Migration 0007 introduces ReportSchedule and ReportJob. Report jobs protect their owner foreign key; deactivate accounts instead of deleting owners while reports are retained. In production use existing non-debug settings, PostgreSQL TLS and restricted access.

## Background reports
Open Scheduled reports in the sidebar as an administrator, analyst or auditor. Choose a section, format and lookback period (1–365 days); select one-time, daily or weekly. Recurring jobs run initially and then at intervals from the last scheduling run (UTC, not a calendar time or catch-up schedule). Each schedule has at most one pending/running job. The worker rechecks permissions, enforces tenant and requester ownership, and hashes the artifact. No email attachments or public URLs. Compliance is a current-state inventory report; other sections use the recorded event/creation/update timestamp. Reports are generated from a database read snapshot at worker execution, not an exact historical point-in-time reconstruction. Late arrivals or later edits may differ between reports.

Run one tick locally: `python manage.py dmo_reports --limit 3`. To process continuously, use the supplied systemd service and timer or the existing Celery worker and beat (not both). Install unit files into `/etc/systemd/system/`, check paths and service accounts, run `systemctl daemon-reload` and enable the reports timer. Celery processes one job per minute; use a dedicated queue/worker in busy installations after integration testing. A stale lease can be reclaimed after 30 minutes; fencing prevents an old worker publishing after another claim. A failed job is shown as failed; requeue manually after resolving the problem. Daily/weekly schedules do not retry missed periods, and quota-limited schedules skip that period.

Report limits: XLSX 500,000 rows, PDF 100,000 rows, 32 MiB per artifact, 25 queued/running jobs per organisation, 100 total active/ready jobs per organisation, 30 per user, 10 active schedules per user. These are engineering safeguards, not licence restrictions. Oversize exports fail rather than truncating rows; use smaller time windows or existing streaming CSV. PDF cells are clipped and use Helvetica; full Unicode/font coverage and long text are better suited to XLSX. XLSX limits individual cells to Excel's 32,767 characters. Generation is asynchronous but PDF library may buffer page objects. Benchmark large reports, disk/memory use and database impact before increasing limits. Artifacts are stored in the application database (not publicly served files), with 7-day availability; the expiry task deletes expired artifacts only when the organisation is not under legal hold. Expired held files are preserved but are not available via the normal download route. Reports are derived copies, not part of the signed immutable event archive; backups, user downloads, storage encryption and external legal hold remain administrator responsibilities. Metadata history remains after artifact expiry.

## Agent certificate lifecycle
Generate private key and CSR locally on agent:

```bash
python -m agent.certificates csr --agent lab-01 --key-out agent.key --csr-out agent.csr
```

Transfer only CSR to a trusted CA operator. Use an existing dedicated CA with BasicConstraints CA=true and KeyUsage certificate/CRL signing; do not put CA private key on portal or agents. Independently verify enrollment identity and CSR provenance. On CA host:

```bash
python -m agent.certificates issue --agent lab-01 --csr agent.csr --ca-cert ca.pem --ca-key ca.key --out agent.pem --days 30
python -m agent.certificates crl --ca-cert ca.pem --ca-key ca.key --out revoked.pem --serial HEX_SERIAL
```

For future CRLs supply `--previous revoked.pem` and a new output filename to preserve old entries. Configure existing agent TLS variables `DMO_AGENT_CERT`, `DMO_AGENT_KEY` and CA trust. Pin the printed SHA-256 fingerprint in `DMO_AGENT_CERT_MAP` using the actual agent ID expected by the server; see v0.4 configuration. During renewal add new fingerprint, deploy certificate/key, then remove old fingerprint. Install CRL in the verifying reverse proxy (e.g. nginx ssl_crl) and reload securely. A CRL file alone does not enforce revocation. Short-lived certificates (1–90 days, bounded by CA validity); CSR extensions are ignored, only client-auth leaf certs issued. Automation remains operator-managed: no remote CA service, automatic enrollment, revocation propagation or signing key custody.

## AWS CloudWatch Logs collector
Install `pip install -r requirements-cloud.txt` on the agent. Use a dedicated IAM role restricted to reading the authorised log group (`logs:FilterLogEvents`), and normal SDK credentials. Configure `DMO_SERVER`, `DMO_AGENT_TOKEN`, optionally `DMO_AGENT_CA` and client TLS keys. Log group must contain supported structured JSON audit records (not ordinary multiline/plaintext RDS logs). Example:

```bash
python -m agent.cloudwatch --region ap-south-1 --group /your/authorised/audit/loggroup --source account-region-instance --format pg-json --checkpoint /var/lib/datamanone/aws-cursor.json --start 2026-12-01T00:00:00Z --once
```

Choose a unique stable source label. Supported structured formats: PostgreSQL JSON, MySQL JSON, MariaDB/Oracle/SQL Server exported JSON, normalized metadata JSON. CloudWatch query windows paginate; overlapping reads use stable event IDs; the cursor advances only after every batch is acknowledged. Invalid records and overflow stop the window; narrow the window or fix source formatting without discarding logs. Ignored records are counted, not treated as successful audited queries. Delayed records outside overlap may be missed; monitor source delivery lag, use reconciliation windows, and configure log retention. Do not run multiple agents using the same checkpoint. No raw SQL statements or parameters are intentionally forwarded by adapters. Test source formats for privacy and coverage. AWS charges and native database audit licensing may apply; this is not a complete RDS audit integration for every engine. Azure/GCP native ingestion still pending.

## Production configuration assistant
`python -m operations.setup_config --out /secure/path/server.env` prompts for host/database/CA/password, generates new secret and MFA keys, and writes a new mode-0600 systemd EnvironmentFile. It never overwrites configuration; do not run to replace existing keys. Do not source the file as a shell script. It does not install PostgreSQL, configure TLS, provision systemd units or test connectivity. Set the correct service ownership/permissions, use the existing reverse-proxy and production deployment documentation, then run `manage.py check --deploy`. Enable trusted proxy only after isolating the origin and setting verified forwarding headers. Local MFA initial enrollment needs a controlled onboarding window.

See FEATURE_STATUS.md and VALIDATION.md for exact current limitations.
