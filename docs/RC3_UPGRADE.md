# RC3: runtime stabilisation and access hardening

This is a development release candidate, not a production-ready release. All existing source modules remain included under GPL-3.0. No new migration: apply existing migrations through 0008. Back up and preserve your existing database, deployment settings, certificates, signing/encryption keys and collector spools. Upgrade on a restored development copy first.

## Behaviour changes

* Viewer is now dashboard-only (aggregate security indicators); no detailed alerts, lists, audit records, governance screens, add-ons or query-gateway access. Assign auditor for read-only detailed access. This is a deliberate tightening of access, not a new edition restriction.
* Portal changes and their audit records are committed together. Database integrity conflicts return a generic form error instead of an unhandled exception.
* Organisation switch and lineage filters validate positive signed-64-bit numeric identifiers. The named-query HTTP endpoint uses the existing bounded strict JSON decoder and processes the same decoded values for authorisation and execution.
* Report processing requires an outermost transaction boundary. Do not invoke process_one inside transaction.atomic or an ATOMIC_REQUESTS view. The worker uses a repeatable-read snapshot on PostgreSQL. Portal tests now use TransactionTestCase to avoid Django TestCase wrapping the worker in an incompatible transaction.
* The validator distinguishes dependency blockage from application failure and records skipped gates, return codes and timeouts.

## Local validation (not production)

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-analytics.txt
python -m operations.release verify
python -m operations.validate_release --out ../rc3-validation.json
```

Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-analytics.txt
python -m operations.release verify
python -m operations.validate_release --out ..\rc3-validation.json
```

The validator refuses to overwrite existing output files. Use a fresh filename. It runs in an isolated temporary SQLite lab, not an OS/network sandbox. The optional analytics requirements are needed for the full standalone suite. Do not run it on production. If installation fails, use a trusted PyPI mirror or the existing offline wheelhouse tooling on a connected machine; do not disable TLS or install untrusted packages. See deploy/build-wheelhouse.sh and deploy/install-offline.sh.

When all development gates pass, use the PostgreSQL CI job (see .github/workflows/test.yml) or an isolated PostgreSQL lab to run Django migration checks and tests. Validate all selected connectors and enforcement modes, failover, restore, load, and independent VAPT separately. A green SQLite gate is not production approval.

For a fresh development portal after validation: set DMO_DEBUG=1, run migrate, createsuperuser, optionally demo_data, then runserver 127.0.0.1:8000. Never use demo_data or runserver in production.
