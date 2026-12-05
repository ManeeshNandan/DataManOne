# DataManOne v0.4 — current implementation and remaining gaps

Single GPL-3.0 edition, extending actual v0.3 source. See docs/V04_UPGRADE.md for configuration and validation boundaries. All previous modules retained. No separate paid edition.

| Area | v0.4 addition | Not yet complete / not validated |
|---|---|---|
| PostgreSQL firewall | Restricted TLS client-certificate simple-query endpoint; exact catalog, backend restricted role, masked text responses | Transparent arbitrary PostgreSQL wire proxy, extended protocol, COPY/transactions, native firewall for other DBs; real PostgreSQL executor and drivers not tested |
| Masking | PostgreSQL protocol output masks, previous HTTP gateway and native views | Full cross-engine native response rewriting, prepared statements, type preservation |
| Access governance | Independent approval + catalog-driven PostgreSQL grant/revoke target ledger; target-side expiry worker | Live DB role/lease validation, direct revocation of active sessions, other engines, privileged-session recording and review campaigns |
| Identity | Direct code/PKCE OIDC, strict SAML library integration, DB-backed one-time challenges; previous MFA/LDAP retained | Live IdP validation, SLO, automatic signing-key discovery/rotation, group mapping and identity lifecycle; SAML package not installed here |
| Lineage | PG visible view/foreign-key dependency metadata, graph and connected-component portal | Column-level transformations, stored procedure lineage, runtime data flows and cross-engine dependencies |
| Analyst assistant | Deterministic constrained natural language search and summaries, tenant-scoped | General-purpose local LLM, learning from analyst feedback, online model management |
| ClickHouse | Opt-in default activity menu backend | Full primary authoritative event store, complete pagination/filters, cross-store retention/hold coordination and HA |
| Kafka | Agent direct TLS producer and existing consumer | End-to-end broker, replay, load, ACL, outage and retention testing |
| Agent lifecycle | SHA-256 per-agent TLS certificate binding; Ed25519 signed update staging/downgrade check | Automated certificate issuance/revocation and remote package distribution/install/rollback; CA and release-signing custody |
| Database support | Read-only metadata collectors for SQLite, MySQL, MariaDB, CockroachDB, Db2, Cassandra; previous collectors retained | Full audit support for these engines and native Elasticsearch/managed cloud services; only SQLite exercised here |
| Archive | Independent ordered archive chain verification; previous Object Lock and receipt ledger | Retroactive legal hold propagation, coordinated external retention, independently verified archive completeness, live Object Lock |
| HA | Helm stateless web deployment, prior systemd/K8s/backup guidance | Automated PostgreSQL/ClickHouse/Kafka failover, verified recovery and availability tests; chart untested |
| Install and UX | Offline wheelhouse builder/installer, Helm, OS-based light theme, new portal menus | Actual offline wheel bundles, interactive production wizard, Windows agent service installer, localisation |
| Reporting | Existing streaming CSV and bounded PDF/XLSX | Async scheduled large PDF/XLSX report pipeline, snapshot-consistent delivery |
| Security validation | 43 standalone tests, including real mTLS wire socket and SQLite metadata | Django migration/runtime tests, live native driver and IdP tests, independent VAPT, load testing, HA drills, security certification |

Prior v0.3 details: docs/V03_UPGRADE.md and docs/V03_FEATURE_STATUS.md. The full original enterprise goal is not complete; the modules marked partial are intentionally not represented as production-ready. There are no software edition restrictions. Third-party audit features, infrastructure and licences still apply.
