# DataManOne v0.9 — feature status

One GPL-3.0 edition. Prior modules retained; see V08_FEATURE_STATUS.md and earlier matrices.

| Area | v0.9 implementation | Remaining |
|---|---|---|
| PostgreSQL HA | Multi-host libpq primary selection, connection health checks, writable-primary readiness, singleton maintenance advisory lock | External cluster manager, promotion/fencing, tested failover; no transaction replay |
| Retention | Read-only inventory; remote exact-version COMPLIANCE lock, SHA-256, Ed25519 signature, chain pointer, tenant and membership validation before local purge | External sink retention/holds, archive key rotation mapping, real object store integration |
| Windows | Optional pywin32 SCM service wrapper and example configuration; pure launch-spec tests | SCM installation and runtime tests on Windows; unattended update/restart |
| Deployment | Production preflight, current version manifests, rolling update strategy, container hardening, PostgreSQL CI job | Helm render/cluster validation, full OS provisioning, network policies, TLS/static hosting, external cluster failover |
| Transport | ClickHouse HTTP proxy inheritance disabled | Live connectivity checks |
| Firewall and masking | Restricted typed PostgreSQL endpoint retained | MySQL, transparent protocol proxy, PostgreSQL binary formats, cross-engine masking |
| Agent enrollment and updates | Controlled signed workflow retained | Automatic remote renewal and unattended update orchestration |
| Lineage | Metadata dependencies retained | Runtime lineage |
| Validation | 101 standalone tests pass; additional Django test and CI configuration supplied | Django, live services, performance, recovery drills, independent VAPT |

No new database migration. Existing 0008 remains latest. This is development software, not a production certification.
