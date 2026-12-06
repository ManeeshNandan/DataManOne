# DataManOne v1.0.0-rc.61

**Release candidate 61 — restore signature-first release verification while retaining verified signing snapshots and publisher key pinning. RC59 is qualified main; RC60 unit and release checks failed on signature verification ordering. RC61 requires its own CI.** See [RC61 signature order](docs/RC61_SIGNATURE_ORDER.md). See [RC60 publisher trust](docs/RC60_PUBLISHER_TRUST.md). See [RC59 regression closure](docs/RC59_TLS_DIAGNOSTICS.md). See [RC58 certificate trust](docs/RC58_CERTIFICATE_TRUST.md). See [RC57 active producer retirement](docs/RC57_ACTIVE_PRODUCER.md). See [RC56 writer rotation](docs/RC56_WRITER_ROTATION.md). See [RC55 assessment](docs/RC55_QUALIFIED_BASELINE.md). See [RC54 internal Kafka TLS](docs/RC54_INTERNAL_TLS.md). See [RC53 evidence security](docs/RC53_EVIDENCE_SECURITY.md). See [RC52 release evidence](docs/RC52_RELEASE_EVIDENCE.md). See [RC51 regression assessment](docs/RC51_KAFKA_READINESS.md). See [RC50 regression closure](docs/RC50_QUALIFICATION.md). See [RC49 secure Kafka lab](docs/RC49_KAFKA_SECURITY.md). See [RC48 capacity rehearsal](docs/RC48_CAPACITY.md). See [RC47 evidence contracts](docs/RC47_EVIDENCE.md). See [RC46 rollback correction](docs/RC46_ROLLBACK.md). See [RC45 release assessment](docs/RC45_ASSESSMENT.md). See [RC44 startup security](docs/RC44_SECURITY.md). See [RC43 Kafka replication](docs/RC43_KAFKA_REPLICATION.md). See [RC42 PITR rehearsal](docs/RC42_PITR.md). See [RC41 deployment readiness](docs/RC41_DEPLOYMENT.md). See [RC40 release qualification](docs/RC40_RELEASE.md). See [RC39 delivery reliability](docs/RC39_DELIVERY.md). See [RC38 ingestion efficiency](docs/RC38_PERFORMANCE.md). See [RC37 recovery integrity](docs/RC37_RECOVERY.md). See [RC36 ingestion fencing](docs/RC36_INGESTION.md). See [RC35 identity integrations](docs/RC35_IDENTITY.md). See [RC34 fleet](docs/RC34_FLEET.md). See [RC33 archive integrity](docs/RC33_ARCHIVE.md). See [RC32 gateway](docs/RC32_GATEWAY.md). See [RC31 notifications](docs/RC31_NOTIFICATIONS.md). See [RC30 Kafka](docs/RC30_KAFKA.md). See [RC29 Redis](docs/RC29_REDIS.md). See [RC28 MongoDB](docs/RC28_MONGODB.md). See [RC27 Oracle connector](docs/RC27_ORACLE.md). See [RC26 SQL Server](docs/RC26_SQLSERVER.md). See [RC25 MySQL connector](docs/RC25_MYSQL.md). See [RC24 ClickHouse connector](docs/RC24_CLICKHOUSE.md). See [RC23 MariaDB connector](docs/RC23_MARIADB.md). See [RC22 capacity qualification](docs/RC22_CAPACITY.md). See [RC21 portal security](docs/RC21_PORTAL_SECURITY.md). See [RC20 qualification](docs/RC20_QUALIFICATION.md). See [RC19 qualification](docs/RC19_HA_SIGNING.md). See [RC18 release hardening](docs/RC18_RELEASE_HARDENING.md). See [RC17 recovery and upgrade](docs/RC17_RECOVERY.md). See [RC16 reliability qualification](docs/RC16_RELIABILITY.md). See [RC15 database connectivity](docs/RC15_DATABASE_CONNECTIVITY.md). See [RC14 deployment stabilization](docs/RC14_DEPLOYMENT.md). See [production readiness](docs/RC13_NATIVE_QUALIFICATION.md). Read [RC12 security remediation](docs/RC12_SECURITY_REMEDIATION.md). Read [RC11 production qualification](docs/RC11_PRODUCTION_GATE.md), [RC10 upgrade and security review](docs/RC10_UPGRADE.md), [feature status](docs/FEATURE_STATUS.md), and [validation](docs/VALIDATION.md). Earlier upgrade guides remain in `docs/`. Single GPL-3.0 edition, no feature paywalls.

**One platform. Complete database security as the project goal.**

DataManOne is a single-edition open-source database activity monitoring development release. No paid modules, licence-key checks, telemetry or mandatory cloud services. This package is a functional source foundation, **not a finished or independently assessed enterprise security product**. Read `docs/FEATURE_STATUS.md` before deployment.

## Quick start (development)

Python 3.11–3.13 recommended. SQLite is enabled only in development; production settings require PostgreSQL. Django 5.2 LTS and dependency installation require access to PyPI or a trusted package mirror.

Linux/macOS:

```bash
cd DataManOne
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export DMO_DEBUG=1
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate
python manage.py createsuperuser
python manage.py demo_data
python manage.py runserver 127.0.0.1:8000
```

Windows PowerShell (activate and set the variable before running the same manage.py commands):

```powershell
cd DataManOne
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:DMO_DEBUG = "1"
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate
python manage.py createsuperuser
python manage.py demo_data
python manage.py runserver 127.0.0.1:8000
```

Visit http://127.0.0.1:8000 and log in. Demo data is explicitly synthetic, never collected from a real database. Do not run the development server on a public network. If the migration drift check fails, inspect the output and reconcile it before continuing. RC12 CI passed migration consistency checks.

## Real collector workflow

1. In Django `/admin/`, create an Organisation and assign existing users via Membership. Only platform superusers access Django admin. For testing you may use the demo organisation; for real data create a new one.
2. In the web portal, switch to your organisation. Create an asset, enroll a collector for it, and securely copy the one-time bearer token. Install default policies in Security policies.
3. On an **authorised** PostgreSQL host, configure native audit logging as described in `docs/POSTGRESQL.md`. Give the collector read-only log access, never broad database administration permissions.
4. Copy the project directory to the collector host (the agent itself uses only standard library). Run from the repository root:

```bash
# Set DMO_AGENT_TOKEN securely via an environment file or secret manager.
python -m agent.collector --server https://security.example.org \
  --logs '/var/log/postgresql/*.json' --format pg-json \
  --spool /var/lib/datamanone-agent/spool.sqlite3
```

For a local synthetic test, set the token in your environment and run:

```bash
python -m agent.collector --server http://127.0.0.1:8000 \
  --allow-local-http --logs tests/sample_pg.jsonl --format pg-json \
  --spool local-agent.sqlite3 --once
```

The collector records checkpoints and buffers unsent events in SQLite. The server deduplicates by asset and source event ID. No raw SQL text or bind values are sent; event metadata and object identifiers are still confidential. A source log may contain sensitive SQL: configure it accordingly. If the collector reports rejected records, investigate format/permissions and source coverage. Do not treat heartbeats as evidence of complete auditing.

## Included add-ons

All included in the same edition, configurable per organisation: robust row-volume anomaly detection, failed authentication bursts, sensitive object access alerts, and metadata-based PostgreSQL posture assessment. Heuristic classification runs on submitted column names only. No external AI API or dynamic executable plugin downloads.

## Tests

```bash
python -m unittest discover -s tests -v
# With dependencies installed and DMO_DEBUG=1:
python manage.py check
python manage.py test dam
```

RC12 GitHub CI passed Django checks, migrations, SQLite and PostgreSQL integration, Bandit and the strict Python dependency audit. RC13 adds a separate native Ubuntu qualification workflow. Check the current commit results before deployment. Independent penetration testing is still required.

## Production readiness and deployment

Read `docs/DEPLOYMENT.md`, `docs/SECURITY.md`, `docs/FEATURE_STATUS.md` and `docs/API.md`. Templates for native Ubuntu/systemd/Nginx deployment are provided. Do not deploy to production or process real patient or customer data until a security review, integration test, failure/recovery test and capacity test are complete.

## Licence

GPL-3.0-only is included in `LICENSE` (an actual complete licence file). The earlier design proposed AGPL-3.0; the initial package uses GPL-3.0-only because the canonical AGPL text could not be retrieved in the build environment. Review this choice and third-party dependencies before publishing. No commercial feature restrictions are implemented. The product name and trademark have not been legally cleared.

## Native Ubuntu deployment (RC8)

See [RC8 native installation and monitoring](docs/RC8_UPGRADE.md). The fresh installer stages reviewed offline wheels and deployment files without starting services or migrating the database.

## RC9 performance and compatibility

`python -m operations.ingestion_benchmark --count 10000` measures the file collector and local HTTP fixture. `python -m operations.ingestion_benchmark --django --count 1000` requires Django and exercises the real ingestion view in a disposable SQLite lab. `python -m operations.compatibility` checks synthetic export contracts. These are not production capacity or vendor compatibility certifications.

## RC10 security review

Initial local MFA enrollment now requires out-of-band operator provisioning. See `docs/RC10_UPGRADE.md` before enabling local MFA or upgrading pending enrollments. Existing verified MFA users retain their keys. Run `python -m operations.security_review --out ../security-evidence` for a limited local source review; add `--online` for dependency advisory queries when installed. This is not VAPT.

## RC11 production qualification

Run `python -m operations.production_gate --out ../qualification --online` in a trusted isolated environment after installing the intended requirements and scanners. Supply `--public-key` with an independently trusted publisher key for signature verification. The default native profile now requires local MFA and a metrics token. No new migration. See `docs/RC11_PRODUCTION_GATE.md` for the remaining release gates.
