# DataManOne 1.0.0-rc.1 — feature status

One GPL-3.0 edition. Earlier features retained, see V09_FEATURE_STATUS.md and historical feature matrices.

| Area | RC1 implementation | Remaining |
|---|---|---|
| Release validation | Isolated SQLite test runner and structured gate results | Django dependency installation, successful gates, live PostgreSQL CI |
| Supply chain | Source SHA-256 manifest; optional external Ed25519 signing; installed Python CycloneDX inventory; CI dependency audit | Trusted publisher signature, audited dependency lock, complete container/OS SBOM, CI execution |
| Security | Private no-store middleware, strict bounded collector JSON, metadata input hardening, privacy-aware logging templates | Live proxy tests, comprehensive independent VAPT |
| Performance | Reproducible synthetic normalization microbenchmark | End-to-end throughput, capacity and latency benchmarks |
| Firewall / masking | Restricted typed PostgreSQL endpoint retained | Universal transparent proxy, MySQL wire support, binary protocol, cross-engine response masking |
| HA | Existing multi-host writable-primary selection | External promotion/fencing and tested recovery |
| Retention | Existing protected archive membership verification | External sink coordination, real object store testing |
| Agent lifecycle | Controlled signed enrollment and updates, experimental Windows wrapper | Remote unattended operations and Windows runtime testing |
| Data lineage | Metadata dependencies | Runtime lineage |
| Production installer | Existing configuration and preflight tooling | Full OS provisioning and production deployment verification |

No new database migration. Existing 0008 remains latest. RC1 is not a certified, production-ready v1.0 release.
