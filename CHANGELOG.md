# Changelog

## 1.0.0 — feature freeze

Publication is conditional on successful exact-commit release qualification. Baseline: RC61, all three workflows passed, 15 original evidence archives independently hash-verified.

### Included scope

- PostgreSQL pgAudit metadata monitoring, policy alerts, scoped access and local MFA, collector enrolment and replay deduplication.
- Restricted PostgreSQL exact-query gateway and typed masking; not transparent multi-engine interception.
- Documented MariaDB and export/diagnostic connector profiles for other database engines; Redis TLS ACL observation.
- Durable collector buffering, notification and Kafka ingestion rehearsals; three-broker single-host mTLS/ACL failover and credential retirement.
- Retention/hold and signed archive contracts, logical restoration, same-host physical promotion and named-target WAL recovery.
- Native Ubuntu deployment helpers, locked dependency profile, signature-first manifest verification and optional publisher fingerprint pinning.

### Finalization changes

- Canonical release version 1.0.0 and aligned deployment metadata.
- Upgrade planner recognizes the final release; native rollback baseline advances to qualified RC61.
- Consolidated release, installation, validation and known-limitation guidance.
- No new feature, required dependency, schema migration or licence change.

### Deferred

Cross-host HA and capacity, production certificate authority rotation/revocation, transparent multi-engine enforcement, external identity and storage qualification, independent VAPT, actual trusted publisher signing and production-owner acceptance. See docs/FEATURE_STATUS.md for detailed scope.
