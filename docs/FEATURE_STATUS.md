# DataManOne 1.0.0-rc.11 — feature status

Single GPL-3.0 edition. RC9 modules retained; no new migrations.

| Area | RC11 state | Remaining |
|---|---|---|
| Performance | Byte-bounded collector batches, per-batch add-on settings, loopback benchmark, optional Django lab benchmark | Real Django/PostgreSQL performance, concurrency and sustained-load tests |
| Compatibility | Nine synthetic export fixtures | Version-specific live vendor audit testing |
| Native deployment | Ubuntu 24.04 fresh staging helper, verified offline wheelhouse, TLS Nginx template, explicit schema preparation | Actual Ubuntu install/start, upgrade automation, OS and optional infrastructure provisioning, trusted pinned dependency lock |
| Observability | Protected aggregate metrics, HTTPS readiness probe, alert rules and Grafana template | Live Django scrape, dashboards and alert delivery, host monitoring/tracing, performance tuning |
| HA | Multi-host application selection and read-only per-node topology checks | Cluster manager, fencing, live failover, replication monitoring |
| Recovery | Signed PostgreSQL logical backup, cluster-checked lab restore, evidence, scheduled backup templates | Real restore drill, PITR, external services and key recovery, independent encrypted off-site storage |
| Distributed retention | Signed external attestations, local cleanup and archive holds | Automated external disposition, distributed replay fencing and live validation |
| Agent lifecycle | Controlled local renewals and signed updates | Remote fleet distribution and Windows lifecycle |
| PostgreSQL gateway | Restricted protocol and masking | Transparent interception, general result types, live driver tests |
| MySQL/MariaDB firewall | Monitoring and metadata only | Wire protocol enforcement and masking |
| Portal and identity | Earlier functionality retained, out-of-band initial MFA provisioning | Django runtime, identity-provider testing, controlled MFA reset process |
| Lineage | Metadata dependencies | Runtime data movement |
| Release | Standalone tests, source manifest, checksums, limited AST checks and scanner evidence runner | Django runtime, Bandit, dependency audit, trusted signature, independent VAPT |

Not approved for production. See RC11_PRODUCTION_GATE.md, RC10_UPGRADE.md and VALIDATION.md.
