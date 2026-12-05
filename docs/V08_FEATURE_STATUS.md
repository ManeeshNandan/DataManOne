# DataManOne v0.8 — feature status

Single GPL-3.0 edition. Prior functionality retained. See V07_FEATURE_STATUS.md and earlier version matrices for previous implementation boundaries.

| Area | v0.8 source implementation | Remaining |
|---|---|---|
| Local AI | Opt-in Ollama-compatible loopback HTTP client, strict filter validation, explicit analyst confirmation, tenant-scoped ORM metadata search | Live model and Django tests; no autonomous investigation or SQL generation |
| Agent enrollment | Ed25519-signed, short-lived CSR-specific approvals; private transactional SQLite ledger and idempotent certificate issuance | Network enrollment service, automatic renewal, CA/CRL distribution, portal fingerprint registration |
| ML lifecycle | Tenant-scoped administrator inventory and audited model reset; serializes with training | Retention policy and model replay, drift metrics, live concurrency tests |
| Collector transport | Environment proxies disabled, capped acknowledgements | Live transport regression and failure testing; explicit proxy support not supplied |
| Database firewall | Existing restricted PostgreSQL typed-query gateway retained | Transparent proxy, PostgreSQL binary formats, MySQL and cross-engine firewall/masking |
| Lineage | Existing column dependencies | Runtime/cross-database lineage |
| Agent updates | Existing operator-controlled signed activation/rollback | Unattended upgrades, service restart orchestration, Windows service |
| Infrastructure | Existing deployment templates | Automated failover, coordinated distributed retention, full production installer |
| Validation | 87 standalone tests pass; two new Django integration tests supplied | Full Django runtime, live database, cloud, identity and local LLM validation; load, recovery and VAPT |

This is not production-ready. Technical safety caps are not licensing restrictions.
