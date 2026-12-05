# DataManOne 1.0.0-rc.8 — feature status

Single GPL-3.0 edition. RC7 modules retained; no new migrations.

| Area | RC8 state | Remaining |
|---|---|---|
| Native deployment | Ubuntu 24.04 fresh staging helper, verified offline wheelhouse, TLS Nginx template, explicit schema preparation | Actual Ubuntu install/start, upgrade automation, OS and optional infrastructure provisioning, trusted pinned dependency lock |
| Observability | Protected aggregate metrics, HTTPS readiness probe, alert rules and Grafana template | Live Django scrape, dashboards and alert delivery, host monitoring/tracing, performance tuning |
| HA | Multi-host application selection and read-only per-node topology checks | Cluster manager, fencing, live failover, replication monitoring |
| Recovery | Signed PostgreSQL logical backup, cluster-checked lab restore, evidence, scheduled backup templates | Real restore drill, PITR, external services and key recovery, independent encrypted off-site storage |
| Distributed retention | Signed external attestations, local cleanup and archive holds | Automated external disposition, distributed replay fencing and live validation |
| Agent lifecycle | Controlled local renewals and signed updates | Remote fleet distribution and Windows lifecycle |
| PostgreSQL gateway | Restricted protocol and masking | Transparent interception, general result types, live driver tests |
| MySQL/MariaDB firewall | Monitoring and metadata only | Wire protocol enforcement and masking |
| Portal and identity | Earlier functionality retained | Django runtime and migration validation |
| Lineage | Metadata dependencies | Runtime data movement |
| Release | Standalone tests, source manifest and checksums | Runtime validation, dependency audit, trusted signature, independent VAPT |

Not approved for production. See RC8_UPGRADE.md and VALIDATION.md.
