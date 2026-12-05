# DataManOne v0.7 feature status

One GPL-3.0 edition. Prior v0.6 modules retained. See V06_FEATURE_STATUS.md for the previous matrix and V07_UPGRADE.md for configuration and constraints.

| Area | v0.7 implementation | Remaining |
|---|---|---|
| PostgreSQL wire gateway | Typed text parameters in exact approved statements, server-side RawCursor binding, masked responses, fixed catalog authorization | General driver compatibility, binary formats, transaction passthrough, arbitrary SQL, MySQL/other wire protocols; live backend tests |
| Intelligence | Opt-in persistent online volume baseline, per asset and hashed stream key, bounded training state, transactional persistence | Replay/backfill for late events, model reset and lifecycle policy, retention/expiry of aggregate state, benchmark and alert tuning, local LLM |
| Lineage | Metadata-derived foreign-key column pairs and view-to-input-column references in portal | Exact view output-column mapping, query/runtime and cross-database lineage; live PostgreSQL metadata query validation |
| Collector reliability | Strict count acknowledgement validation for file spool, polling, Redis ACL collectors | End-to-end transport and fault injection testing |
| Cloud | v0.6 AWS/Azure/GCP structured audit collectors retained | Live cloud testing, provider schemas and delayed events |
| Identity/governance | Prior MFA, AD/LDAP/OIDC/SAML, access provisioning retained | Live identity and permission tests |
| Agent lifecycle | Existing signed release activation and operator rollback, certificates | Automated enrollment, remote unattended updates, Windows service |
| Reporting/archives | Prior scheduling, exports, protected archival | Distributed retention coordination, benchmarks |
| Infrastructure | Existing native/container/Helm templates | Automated HA/failover, full production installer, load and recovery drills |
| Security validation | 76 standalone tests pass; added two Django tests | Django migration/runtime, real database/cloud/IdP integrations and independent VAPT |

Not a production-ready release. No feature paywalls; safety and resource caps still apply.
