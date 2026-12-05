# DataManOne 1.0.0-rc.6 — feature status

Single GPL-3.0 edition. RC5 modules retained. New migration 0009_retention_decision.

| Area | RC6 state | Remaining |
|---|---|---|
| Distributed retention | Signed exact-event plans, per-sink independent attestations, separate plan-and-evidence approval, live archive verification, local transaction and decision ledger | Automated external disposition and hold propagation to external sinks, historical destination mapping, distributed replay fencing, live database/storage tests |
| Legal hold | Local hold first, bounded S3 version-level ON propagation, remote hold checks before purge, alert-linked evidence preserved | Live S3 validation, governed release of remote holds, external sink coordination |
| Agent lifecycle | RC5 renewal, local signed updates and rollback | Remote fleet distribution and Windows lifecycle |
| PostgreSQL gateway | Restricted protocol with masking | General binary result types and transparent interception, live driver tests |
| MySQL/MariaDB firewall | Monitoring and metadata only | Wire protocol enforcement and masking |
| Portal and identity | Previous functionality retained | Django runtime and migration validation |
| Lineage | Metadata dependencies | Runtime data movement |
| HA/recovery | Multi-host selection | Promotion/fencing and recovery drills |
| Release | Standalone checks and manifest | Runtime checks, dependency audit, trusted signature and independent VAPT |

Not approved for production. See RC6_UPGRADE.md and VALIDATION.md.
