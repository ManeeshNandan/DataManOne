# DataManOne v0.3 — implementation and gaps

Single GPL-3.0 edition. The archive extends the actual v0.2 source. A module being present is not a claim that its complete production integration is proven. Django and database services were unavailable here. See VALIDATION.md.

| Requirement | v0.3 delivered | Not yet complete |
|---|---|---|
| Portal, RBAC, tenant management, audit policies, incidents, compliance, reports | Existing implementation retained; new migrations, scoped views and tests | Live Django migration, integration and security testing |
| Database posture (DSPM) | PG settings, privileged accounts, PUBLIC grants, reviewed metadata classification; findings and health counts | Full engine-specific controls, CVE/version feed, scoring and remediation coverage |
| Native audit | PG file collector + live metadata; direct fixed-projection polling SQL Server, Oracle, ClickHouse; Redis 7+ ACL denial telemetry; existing file adapters MySQL, MariaDB, MongoDB | Real driver fixtures and service tests; direct MongoDB/MySQL/MariaDB audit collection; Redis full command coverage not possible from ACL LOG |
| More database engines | Additional asset types and normalized audit contract | Native Db2, CockroachDB, SQLite, Cassandra, Elasticsearch, managed-service cloud collectors |
| Discovery | Explicit authorized IP/port allowlist reachability CLI | Automatic inventory import/reconciliation, verified service fingerprints and network-wide inventory |
| Active sessions | PG point-in-time snapshots with backend start; local exact-identity query cancellation CLI | Portal-managed session termination/approval, multi-engine live sessions |
| Firewall | Existing PostgreSQL native permission/masked-view plan, approved named read-only HTTP query gateway | Transparent wire-protocol interception for PostgreSQL/MySQL/etc; pre-execution blocking of arbitrary native client SQL |
| Dynamic masking | Role-based redact/null/HMAC/pass output rules for named HTTP queries; PostgreSQL masked views | Native wire response rewriting and comprehensive per-engine masking |
| AD/LDAP | Optional LDAPS search/bind; explicitly provisioned active local user; restricted emergency account backend | Live AD and LDAP tests, group mapping/lifecycle; direct SAML and OIDC clients (existing external gateway integration retained) |
| MFA | Local TOTP enrollment and replay protection, hashed single-use recovery codes, session gating, rate limiting | Production onboarding/reset/recovery workflow and identity integration tests |
| Agent security | Token rotation, optional client certificate loading and Nginx certificate-verification check | Per-agent cert identity binding, automatic PKI issuance/revocation and signed remote updates |
| Access governance | Requests, independent admin decisions, expiry, notes; no automatic grants | Recertification campaigns, automatic grant/revoke, privileged-session recording and directory lifecycle |
| Schema change | Bounded metadata snapshots, schema delta, findings and policy history/restore | Complete schema definitions, DDL approval and dependency/lineage graphs |
| DLP | Reviewed sensitive-object row-volume alert, decoy-object alerts, metadata correlation | Content-aware prevention, honeytoken provisioning, data lineage, cross-engine DLP |
| Secrets | Local Fernet-encrypted agent secret bundle, manual key rotation, restricted launcher | Central vault/KMS, automated database credential rotation, recovery and key escrow |
| Threat analytics | Robust volume, seasonal opt-in, distinct-signal risk correlation, optional offline Isolation Forest scoring routine | Model training/serving pipeline, analyst feedback, natural-language search, local assistant, online ML |
| SOC | Case investigation timeline, append-only-through-portal analyst notes and evidence references, opt-in triage command | Evidence file custody, SLA/escalation workflow, automatic response beyond case creation |
| Kafka | TLS publishing + separate per-agent trusted-topic ingestion consumer with post-commit offset acknowledgment | Agent-side direct Kafka producer, broker ACL provisioning, throughput and replay testing |
| ClickHouse | Tenant-parameterized analytical mirror search in portal; original PostgreSQL activity explorer retained | Primary query store, partition/index tuning, distributed query and retention synchronization |
| Archive | Ed25519 signed chains, S3-compatible Object Lock COMPLIANCE version/checksum/hold verification; per-event receipt ledger; archive-gated purge | External object-store integration, retroactive hold propagation and periodic independent full-chain verification, key custody |
| Reporting | Streaming all matched CSV rows; PDF/Excel explicit bounded page parameter; UTC event date filters | Asynchronous scheduled report generation, large snapshot-consistent XLSX/PDF, delivery workflow |
| SIEM | TLS syslog forwarding retained | Vendor-specific integration testing and receipt confirmation |
| Platform hardening | CSP, IP throttling, MFA, agent certificate check, token rotation | Comprehensive security review, RBAC isolation tests, per-client quotas, full session inventory/revocation, key rotation automation |
| HA and DR | External DB design, Kubernetes replicated web deployment template, readiness, Prometheus metrics, previous backup/restore scripts | Actual PostgreSQL/ClickHouse/Kafka HA failover, operator-managed infrastructure, verified restore drills; Helm and Windows service packages |
| Deployment | Native development installer, Dockerfile and Kubernetes templates, systemd files | Production install wizard, full offline packaging, reproducible pinned builds, signed releases/SBOM, Rocky/Windows/Helm installers |
| UI | Additional pages and existing responsive portal | Dark/light preference, translation catalogue, polished setup wizard and add-on catalogue |
| VAPT / load tests | Static compilation and standalone regression tests; Django integration tests provided | Independent VAPT, live load/latency/HA/retention testing. No 10k EPS or 99.99% guarantee. |

External provider licences and auditing permissions remain applicable. All features supplied in this archive are free, but third-party infrastructure costs may apply. No artificial edition restrictions. Never deploy to production without independent validation and backups.
