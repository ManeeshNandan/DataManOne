# DataManOne 1.0.0-rc.34 — feature status

Single GPL-3.0-only edition. Evidence baseline: RC33 commit 6e5f7bc196627f89980318415b92d57627bb8cd9; [Tests](https://github.com/ManeeshNandan/DataManOne/actions/runs/47599308902), [Release validation](https://github.com/ManeeshNandan/DataManOne/actions/runs/47599308937), and [Native production lab](https://github.com/ManeeshNandan/DataManOne/actions/runs/47599308885) all passed. These results do not certify RC34; inspect CI at the exact candidate commit.

| Area | Implemented or qualified scope | Remaining |
|---|---|---|
| Native installation | Ubuntu 24.04, PostgreSQL 16, offline wheels, systemd/Nginx/HTTPS, locked base Python profile, same-schema rollback rehearsal | Site-specific OS and optional dependencies, migration upgrades, independent publisher trust |
| PostgreSQL monitoring | Native pgAudit metadata collection, deduplication, policy alerts, concurrent and paced ingestion | Source audit completeness and production capacity |
| Other engines | Live MariaDB audit-file lab; MySQL Community diagnostic export; SQL Server and Oracle audit-file/trail export; ClickHouse query-log export; MongoDB Community diagnostic profiler; Redis 7.2 TLS ACL denial lab | General and Enterprise Audit parity, live source transports for export-only profiles, vendor-specific coverage |
| Reliability | Collector outage buffering and replay, Kafka single-broker interruption/replay lab, local STARTTLS notification rejection/retry lab | Multi-broker TLS/ACL/failover, distributed load, external relay/mailbox delivery, exactly-once external effects |
| Recovery and HA | Signed logical backup, separate restore cluster, event digest, same-host controlled physical promotion | Restored application validation, PITR, external fencing, real cross-host failover and recovery ownership |
| PostgreSQL gateway | Trusted exact-query catalogue, scoped mTLS identities, typed bind subset, default output redaction, per-role masks, named query API; RC32 live backend guard and restricted wire rehearsal passed | Broad driver compatibility, independently reviewed source privileges and catalogue, transparent interception not implemented |
| MySQL/MariaDB and other firewalls | Monitoring/export connectors, not transparent enforcement | Wire protocol enforcement and masking |
| Retention/archive | Signed archive/attestation contracts and local cleanup/hold; RC33 strict decoding and signed-content comparison | Live immutable storage, external disposition, distributed fencing and live recovery validation |
| Collector lifecycle | Local enrolment, controlled renewals, signed update contracts; RC34 scoped fleet filters and explicit credential lifecycle | RC34 CI, remote fleet rollout, in-flight authentication fencing and remote lifecycle qualification |
| Portal/identity | Scoped RBAC and local MFA, native HTTPS portal security lab | External identity providers and VAPT |
| Analytics/lineage | Metadata and heuristic analytics; optional integration adapters | Runtime lineage and live optional integrations |
| Release | Source manifest, SBOM contract, Bandit and dependency audit, native and connector CI | Exact RC34 evidence, trusted publisher signing, independent VAPT, production-owner acceptance |

The existing tests use synthetic disposable data. Passing a lab does not prove production-scale performance, complete audit coverage, unrestricted protocol compatibility, independent security assessment, or enterprise parity. See [RC32 gateway](RC32_GATEWAY.md) [RC33 archive integrity](RC33_ARCHIVE.md), [RC34 fleet](RC34_FLEET.md), and the earlier qualification guides.
