# DataManOne v0.6 — cloud monitoring and protocol expansion

Development release. All modules remain in one GPL-3.0 edition. Back up the database, environment, keys and private spool/report directories; upgrade in an isolated copy first. No new database migration is needed in this release. Existing migrations through 0007 must be applied. Run:

```sh
pip install -r requirements.txt -r requirements-analytics.txt
export DMO_DEBUG=1 # isolated local development only
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate
python manage.py test dam
python -m unittest discover -s tests -v
```

## Cloud collectors

Install `pip install -r requirements-cloud.txt`. Use dedicated read-only cloud identities scoped to the authorized workspace/resource or project/log. Do not reuse a source/checkpoint across assets. Configure DMO_SERVER (HTTPS), DMO_AGENT_TOKEN, and optionally DMO_AGENT_CA, DMO_AGENT_CERT, DMO_AGENT_KEY. The API token maps all events to one registered database asset. Keep each source isolated. The collectors do not enable provider-side auditing automatically.

Azure supports the resource-specific SQLSecurityAuditEvents table (not legacy AzureDiagnostics). A diagnostic setting and SQL auditing must already be configured. It projects metadata only; action IDs outside its mapping become UNKNOWN. Non-login Succeeded is not proof of execution, so status is unknown. Partial results fail the window. Replace sample identifiers:

```sh
python -m agent.cloud_native azure --source azure-lab --workspace YOUR_WORKSPACE_ID \
  --resource /subscriptions/SUB/resourceGroups/RG/providers/Microsoft.Sql/servers/SERVER/databases/DB \
  --checkpoint /var/lib/datamanone/azure-lab.json --start 2026-12-01T00:00:00Z --once
```

GCP supports structured Cloud Logging payloads whose shape matches an existing audit parser; raw Cloud SQL text logs and generic Cloud Audit Logs are not automatically decoded. Check log names, source metadata and parser fixture before running:

```sh
python -m agent.cloud_native gcp --source gcp-lab --project example-project \
  --log-name audit --instance example-project:instance --format pg-json \
  --checkpoint /var/lib/datamanone/gcp-lab.json --start 2026-12-01T00:00:00Z --once
```

Remove `--once` for continuous collection. Use one process per checkpoint. The bounded overlapping collection windows permit replay after incomplete acknowledgement. Stable source identifiers enable backend deduplication. Extremely delayed records beyond the overlap can require manual replay; provider quotas/retention and unexpected truncation still require operational monitoring. If an event window overflows, narrow `--window` and `--overlap` and retry. No raw statement/parameter text is sent, but identifiers themselves can be sensitive. The GCP normalized format requires metadata-only payloads. Live provider SDK calls have not been tested here.

API references:
- https://learn.microsoft.com/en-us/python/api/overview/azure/monitor-query-readme
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/sqlsecurityauditevents
- https://docs.cloud.google.com/python/docs/reference/logging/latest/client
- https://docs.cloud.google.com/python/docs/reference/logging/latest/entries

## Restricted PostgreSQL extended-query support

Existing mTLS gateway configuration remains unchanged. Supports Parse, Bind, Describe, Execute, Close, Flush, Sync with parameter-free, exact catalog-approved statements and text results. Up to 32 named statements and 32 named portals per session; result/packet caps remain in place. Bind parameters, binary results, partial fetches, transactions, arbitrary SQL and backend session passthrough are unsupported. Errors discard subsequent extended messages until Sync. Masking is applied by the existing executor. Use an isolated read-only database role; the catalog is trusted operator configuration. Existing socket test now exercises extended messages over real mTLS using mocked backend results. Native clients and real PostgreSQL execution need compatibility testing. Not a general transparent firewall.

## Adaptive volume detector

Enable `adaptive_volume` in Add-ons for a selected organisation. It is disabled by default. The detector uses up to 500 older observations for the same asset/database/user/operation/object, at least 30 observations, log-scale robust initialization and clipped exponential updates. It excludes the current event from training; it is replay-based rather than a persistent trained ML model. Alerts are explainable heuristic indicators, not proof of exfiltration. Benchmark overhead and tune on synthetic workloads before enabling widely.

## Agent releases

Operator-managed local release installer for POSIX. Use a dedicated trusted release directory writable only by the operator; run one installer at a time. Prepare a ZIP with `agent/collector.py` at its root, a trusted Ed25519 signed manifest (see agent.trust), and the pinned public key. No release signing key is distributed. Installer verifies package then extracts into a versioned directory and switches `current` atomically. Traversal, symlinks and oversize archives are rejected. Dependencies, private keys, spools and configuration must stay outside the versioned source directory. It never automatically executes or restarts a service. Stop agent, check dependencies, switch, restart and health-check manually. Rollback intentionally selects an existing trusted release; it does not reverify previously installed source, and is not automatic. Protect installed releases against tampering. Example:

```sh
python -m agent.release_install --root /opt/datamanone-agent install \
  --package datamanone-agent-0.6.0.zip --manifest manifest.json --signature manifest.sig \
  --public-key release.pub --current-version 0.5.0
python -m agent.release_install --root /opt/datamanone-agent rollback --version 0.5.0
```

The archive is the whole product, not a separately signed agent release. Prepare/sign the agent release in your release process. The explicit rollback bypasses upgrade version ordering, and must be limited to authorized operators.

## Validation gate

Django/psycopg not installed: pip package index returned no compatible distributions here. No live database or provider credentials/services used. Test migrations, tenant isolation, mTLS revocation, native driver compatibility, cloud ingestion, report jobs and upgrade/rollback in a non-production environment. Independent VAPT, benchmarking, HA and recovery drills remain required.
