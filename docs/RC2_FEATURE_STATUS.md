# DataManOne 1.0.0-rc.2 — feature status

Single GPL-3.0 edition; RC1 source features retained. See RC1_FEATURE_STATUS.md and earlier release notes.

| Area | RC2 change | Remaining |
|---|---|---|
| Local MFA | Fresh login invalidates prior assurance; one-hour maximum; legacy markers rejected | Live Django integration and enrollment security review |
| Metadata ingestion | Bounded text and control-character validation; duplicate inventory rejection; scoped IPv6 rejection | Database-backed regression tests |
| Web security | Cache, CSP, frame and MIME protections applied to early responses | Browser and reverse proxy interoperability |
| Release lab | Allowlisted child environment, temporary home and local email backend | Not an OS/network sandbox; Django runtime still unavailable |
| Package integrity | Reject more private filename variants; version metadata aligned | Trusted signing, dependency lock and full supply-chain assessment |
| Firewall / masking | Restricted typed PostgreSQL endpoint retained | Universal transparent proxy, MySQL wire support, binary protocol, cross-engine response masking |
| HA | Multi-host primary selection retained | External promotion/fencing and tested recovery |
| Retention | Protected archive membership verification retained | External sink coordination and real object storage tests |
| Agent lifecycle | Controlled signed enrollment and updates retained | Remote unattended operations and Windows runtime testing |
| Lineage | Metadata dependency graphs | Runtime lineage |
| Installation | Native and offline scripts, configuration/preflight retained | Full OS provisioning and production verification |

No new migrations. Latest remains 0008. Not approved for production.
