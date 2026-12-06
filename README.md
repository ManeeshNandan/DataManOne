# DataManOne v1.0.0

**Open-source database activity monitoring, security governance and operational visibility.**

[Product website (GitHub Pages)](https://maneeshnandan.github.io/DataManOne/) · [Website source](https://github.com/ManeeshNandan/DataManOne/tree/gh-pages)

[![Tests](https://github.com/ManeeshNandan/DataManOne/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/ManeeshNandan/DataManOne/actions/workflows/test.yml)
[![Release validation](https://github.com/ManeeshNandan/DataManOne/actions/workflows/release-validation.yml/badge.svg?branch=main)](https://github.com/ManeeshNandan/DataManOne/actions/workflows/release-validation.yml)
[![Native lab](https://github.com/ManeeshNandan/DataManOne/actions/workflows/native-qualification.yml/badge.svg?branch=main)](https://github.com/ManeeshNandan/DataManOne/actions/workflows/native-qualification.yml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)

DataManOne helps database administrators, security teams and platform engineers collect database activity metadata, investigate suspicious behavior, manage security policies and maintain audit evidence in a self-hosted environment. All included capabilities are available in one edition, with no license-key checks, paid feature gates or mandatory cloud services.

[Getting started](#getting-started) | [Database support](#database-support) | [Deployment](#deployment) | [Security](#security-and-privacy) | [Documentation](#documentation)

## Capabilities

- **Database activity monitoring:** native PostgreSQL pgAudit collection, searchable events and policy-based alerts.
- **Security governance:** organization-scoped access, role-based permissions, local MFA, sensitive-object access and failed-authentication detection.
- **Collector management:** scoped enrollment and credentials, health monitoring, durable local buffering and replay deduplication.
- **Restricted PostgreSQL gateway:** approved query catalogs, typed parameters, mTLS client identities and role-based output masking.
- **Audit evidence:** retention and hold controls, signed archive contracts, backup and recovery tooling.
- **Integration and resilience:** documented connector profiles, Kafka ingestion and notification delivery rehearsals, metadata-based classification and posture assessment.

## Architecture

```mermaid
flowchart LR
    A[Authorized database audit sources] --> B[Collectors and local spool]
    B -->|HTTPS| C[DataManOne ingestion API]
    B -. Optional Kafka profile .-> K[Kafka]
    K --> C
    C --> D[(PostgreSQL event store)]
    C --> E[Policy evaluation and alerts]
    D --> F[Web portal and reports]
    E --> F
    E -. Notification outbox .-> G[SMTP or configured integration]
```

The reference server stack is Python, Django 5.2 LTS, PostgreSQL, Gunicorn, Nginx and systemd. SQLite is for local development only. The restricted gateway and optional integration profiles have separate configuration and qualification boundaries.

## Database support

| Engine | Implemented and lab-tested profile |
| --- | --- |
| PostgreSQL 16 | Native pgAudit monitoring and restricted gateway |
| MariaDB 10.11 | Native audit-file collection |
| MySQL 8.4 Community | General-log diagnostic projection; not Enterprise Audit |
| SQL Server 2022 | Native audit export projection; live ODBC transport not qualified |
| Oracle Database Free | Unified audit export projection; live TCPS polling not qualified |
| ClickHouse 25.8 | Query-log projection; live HTTPS polling not qualified |
| MongoDB 8.0 Community | Diagnostic profiler projection; not Enterprise Audit |
| Redis 7.2 | TLS-protected ACL denial observations; not full command audit |

Support refers to the specific profiles tested in disposable labs, not complete vendor audit coverage or transparent firewall enforcement across engines. See the [feature matrix](docs/FEATURE_STATUS.md).

## Getting started

For local evaluation, use Python 3.11-3.13 and synthetic data. Python 3.12 is the native reference profile.

```bash
git clone https://github.com/ManeeshNandan/DataManOne.git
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

On Windows PowerShell, create the environment with `py -3 -m venv .venv`, activate with `.\.venv\Scripts\Activate.ps1`, install requirements and set `$env:DMO_DEBUG = "1"` before running the management commands.

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in. The demo is synthetic. Never expose Django's development server publicly.

### Connect an authorized PostgreSQL source

1. Create an organization and membership in Django admin; sign in to the portal and select the organization.
2. Create a database asset, enroll a collector, securely store its one-time bearer token and install the default security policies.
3. Configure source auditing using the [PostgreSQL guide](docs/POSTGRESQL.md). Give a dedicated collector account read-only access to the required audit files.
4. Set `DMO_AGENT_TOKEN` through a protected environment or secret manager and start the collector from the project directory:

```bash
python -m agent.collector --server https://security.example.org \
  --logs '/var/log/postgresql/*.json' --format pg-json \
  --spool /var/lib/datamanone-agent/spool.sqlite3
```

Check ingestion, rejected records and spool health. Collector heartbeats do not prove complete audit coverage.

## Deployment

The tested native reference profile is Ubuntu 24.04 LTS, Python 3.12, PostgreSQL 16, Gunicorn, Nginx, systemd and HTTPS. Follow the [release and installation guide](docs/V1_RELEASE.md) and [deployment guide](docs/DEPLOYMENT.md) for staging, configuration, backup and rollback. Docker, Helm and Kubernetes files are deployment examples, not certified cluster installations.

Check source integrity from a clean checkout:

```bash
python -m operations.release verify
```

An unsigned manifest verifies file integrity, not publisher identity. If a trusted publisher supplies a detached signature, verify it with the independently obtained public key and expected fingerprint as described in the release guide.

## Validation and release status

The feature-frozen 1.0.0 baseline at [641a9c8](https://github.com/ManeeshNandan/DataManOne/commit/641a9c8afc6861ae55e894bc8f7641b9e9fb5a2f) passed all 17 CI jobs across [Tests](https://github.com/ManeeshNandan/DataManOne/actions/runs/47611066434), [Release validation](https://github.com/ManeeshNandan/DataManOne/actions/runs/47611066440) and [Native production lab](https://github.com/ManeeshNandan/DataManOne/actions/runs/47611066525). The 15 original evidence archives were downloaded and their sizes and SHA-256 digests verified. Results include native installation, portal isolation, restricted gateway, rollback/re-upgrade, local recovery and secure Kafka labs.

Review the [validation record](docs/VALIDATION.md) and the workflow results for the exact checkout being deployed. A stable version tag requires exact-commit qualification and publication. The lab results do not establish production capacity, external infrastructure qualification or independent security certification.

Run development checks locally after installing the requirements:

```bash
python -m unittest discover -s tests -v
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test dam
```

Use the debug environment from the quick start; do not run development tests against a production database.

## Security and privacy

- Use only on authorized systems. Source audit logs and collected metadata can contain confidential information.
- Use verified TLS, restricted service roles, protected credentials, local MFA and least-privilege access.
- The documented metadata collector does not transmit raw SQL text or bind values; audit source coverage and privacy configuration remain operator responsibilities.
- The restricted gateway is not a universal transparent database firewall.
- Before sensitive production use, complete independent VAPT, publisher trust establishment, representative capacity testing, site-specific recovery and infrastructure validation, and owner acceptance.

Report vulnerabilities using the [security policy](SECURITY.md). See the [security guide](docs/SECURITY.md) for deployment responsibilities and known limitations.

## Documentation

| Resource | Purpose |
| --- | --- |
| [Release and installation](docs/V1_RELEASE.md) | Native staging, upgrade, rollback and publication |
| [Feature status](docs/FEATURE_STATUS.md) | Supported scope and limitations |
| [Deployment](docs/DEPLOYMENT.md) | Infrastructure and operational setup |
| [PostgreSQL](docs/POSTGRESQL.md) | Source auditing and collector setup |
| [API](docs/API.md) | Integration contracts |
| [Validation](docs/VALIDATION.md) | CI and qualification evidence |
| [Changelog](CHANGELOG.md) | Release history |
| [Contributing](CONTRIBUTING.md) | Development and contributions |

## License

DataManOne is licensed under [GPL-3.0-only](LICENSE). Contributions, bug reports and responsible security disclosures are welcome through the project repository.
