# DataManOne 1.0.0-rc.5 — feature status

Single GPL-3.0 edition. RC4 modules retained; no new migrations.

| Area | RC5 state | Remaining |
|---|---|---|
| Agent certificate lifecycle | Renewal window, persistent CSR/key, direct CA verification, controlled activation and rollback, local timer | Remote enrollment/approval, fingerprint registration and CRL distribution automation, live portal tests |
| Agent updates | Signed local package staging, version watermark, restart/health check, rollback journal and local timer | Central fleet orchestration, remote distribution, Windows update support, systemd runtime validation |
| PostgreSQL gateway | RC4 restricted mixed-format parameters and fail-closed masking retained | Live driver tests, general binary results, transparent interception |
| MySQL/MariaDB firewall | Monitoring and metadata only | Wire protocol enforcement and masking |
| Portal and identity | Previous functionality retained | Django runtime, migration and tenant isolation validation |
| Lineage | Metadata dependencies | Runtime data movement |
| HA/recovery | Multi-host selection | Promotion/fencing, recovery/load tests |
| Retention | Verified immutable archive safeguards | Distributed sink coordination and live storage tests |
| Release | Standalone checks and manifest | Runtime checks, dependency audit, trusted signature, independent VAPT |

Not approved for production. See RC5_UPGRADE.md and VALIDATION.md.
