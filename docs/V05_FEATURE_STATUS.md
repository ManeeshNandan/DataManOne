# DataManOne v0.5 status

Single open-source GPL-3.0 edition. v0.4 baseline retained; historical details in V04_FEATURE_STATUS.md. This release focuses on operational gaps, not universal database security completion.

| Area | v0.5 implementation | Remaining work |
|---|---|---|
| Reports | Persistent owner/tenant-scoped queue, daily/weekly schedules, lease fencing, expiring hashed PDF/XLSX, systemd/Celery workers | Django runtime, large-scale benchmarks, email delivery, externally immutable copies, exact historical snapshots |
| Agent certificates | Local CSR generation, offline CA signing, short-lived client certificates, signed cumulative CRLs | Automated enrollment, proxy revocation distribution, remote update installation/rollback |
| Cloud | AWS CloudWatch structured audit log collector with pagination, stable IDs and checkpoints | Live AWS, plaintext RDS formats, Azure/GCP native collectors and audit coverage |
| Configuration | Interactive private production env generator, mTLS proxy setting guard | Full installer and service provisioning, Windows installer, localisation |
| Database firewall | Prior restricted PostgreSQL simple-query gateway | Full transparent multi-engine protocol, prepared statements, transactions, cross-engine masking |
| Governance | Prior PostgreSQL access leases, posture, schema, incident and policy history | Live database grant/revoke, other engines, automated access certification |
| AI/lineage | Prior rules, seasonal scoring, standalone Isolation Forest, metadata dependency graph, deterministic assistant | Local LLM, online learning, column-level and runtime lineage |
| HA | Prior Helm and deployment templates | Automatic infrastructure failover, recovery drills, load benchmarks |
| Storage | PostgreSQL authoritative, ClickHouse optional search and mirror, Kafka ingestion, signed archives/Object Lock | Cross-store retention and hold coordination, full ClickHouse primary storage, live integration |
| Identity | Prior local MFA, AD/LDAP, direct OIDC/SAML | Live IdP validation, group mapping, identity lifecycle |
| Security | Prior hardened components plus report permissions, certificate and config tooling | Django runtime, end-to-end native integration, independent VAPT, audit and production readiness |

All capabilities are free; technical resource safeguards are not feature paywalls. No claims of validated production capacity or regulatory certification.
