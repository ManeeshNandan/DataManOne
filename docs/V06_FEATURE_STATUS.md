# DataManOne v0.6 feature status

Single GPL-3.0 edition, preserving v0.5 source. Historical matrix: V05_FEATURE_STATUS.md.

| Area | v0.6 change | Remaining |
|---|---|---|
| PostgreSQL firewall | Parameter-free extended query subset in existing mTLS exact-catalog gateway | Arbitrary parameterized queries, binary formats, transactions, transparent multi-engine firewall, native driver/live backend validation |
| Cloud | Azure resource-specific SQL audit; Google Cloud structured Cloud SQL logging; prior AWS retained | Live cloud testing, raw/provider-specific GCP audit parsers, legacy Azure schemas, delayed events and quota monitoring |
| Intelligence | Opt-in adaptive robust volume detection integrated into ingestion | Persistent online learning, local LLM, load benchmarks, column-level/runtime lineage |
| Agent updates | Signed ZIP extraction and atomic version switch; explicit rollback | Remote orchestration, unattended deployment and automatic health rollback, Windows service, automatic enrollment |
| Reports and retention | v0.5 report scheduling and archive safeguards retained | Distributed retention coordination, benchmarks, email delivery |
| Identity/governance | Prior local MFA, AD/LDAP/OIDC/SAML and access workflows retained | Live IdP and native permission testing |
| Deployment | CI installs analytics dependency for standalone tests; upgrade notes | Automated HA, installation wizard, disaster recovery validation |
| Security | 65 passing standalone tests including mTLS extended protocol with mocked backend | Django runtime, database/cloud integration, independent VAPT |

No artificial licensing limits. Resource safety limits still apply. Development release, not certified for production.
