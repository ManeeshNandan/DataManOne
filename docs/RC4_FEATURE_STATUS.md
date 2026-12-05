# DataManOne 1.0.0-rc.4 — feature status

Single GPL-3.0 edition. RC3 source retained; no new migrations. Read RC4_UPGRADE.md for the explicit masking compatibility change.

| Area | RC4 change | Remaining |
|---|---|---|
| PostgreSQL gateway | Opt-in scalar binary parameters; mixed bind formats; text-OID binary results; validated catalog; optional leaf CRL | Live driver tests, general binary result types, transparent interception, transaction support |
| MySQL/MariaDB gateway | Existing monitoring and metadata collectors only | Native wire firewall and native-client masking |
| Masking | Explicit release rules; unspecified columns redact in both gateways | Cross-engine native response masking; policy validation against source access |
| Portal | RC3 role hardening retained | Django runtime and cross-tenant validation |
| Agent lifecycle | Existing controlled enrollment, signed packages, rollback | Remote renewal, unattended updates and Windows service validation |
| Lineage | Existing column-level metadata dependencies | Runtime data movement |
| HA/recovery | Existing multi-host selection and deployment guidance | Promotion/fencing, recovery and load tests |
| Retention | Existing verified immutable archive safeguards | Distributed sink coordination and live storage tests |
| Release | Standalone validation and integrity tooling | Runtime checks, dependency audit, trusted publisher signature, VAPT |

Not approved for production.
