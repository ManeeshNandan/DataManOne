# DataManOne 1.0.0-rc.3 — feature status

One GPL-3.0 edition. RC2 source retained, with access tightening. No new migrations. See RC2_FEATURE_STATUS.md and earlier notes for complete history.

| Area | RC3 change | Remaining |
|---|---|---|
| Portal | Viewer limited to aggregate dashboard; protected list and governance routes | Runtime role matrix and UI testing |
| Integrity | Form constraint conflicts handled; audit entry atomic with edits | Database-backed verification |
| Gateway | Strict bounded JSON decoding, single parse, viewer denied | Live driver testing, universal transparent proxy, MySQL wire support, binary protocol, cross-engine masking |
| Input | Numeric PK validation, non-ASCII metrics token handling | Broader fuzzing and VAPT |
| Report worker | Outermost transaction contract, TransactionTestCase integration harness | SQLite and PostgreSQL runtime testing |
| Release | Dependency gate, skipped-gate and timeout diagnostics | Django installation and actual application validation |
| HA/recovery | Existing multi-host selection and deployment guidance | Promotion/fencing, recovery and load tests |
| Retention | Existing verified archive safeguards | External sink coordination and live immutable storage tests |
| Agent lifecycle | Existing signed enrollment and update tooling | Unattended remote operations and Windows runtime |
| Lineage | Existing metadata dependencies | Runtime lineage |
| Installation | Existing setup/preflight/offline tools | Full production installer and verification |
| Security | Existing security controls | Dependency audit, trusted publisher signature, independent VAPT |

Not approved for production.
