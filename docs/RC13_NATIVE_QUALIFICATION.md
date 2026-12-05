# RC13 — Native production qualification

RC12 passed both GitHub Actions workflows (runs 47541009267 and 47541009264), including Django and PostgreSQL integration tests, Bandit and strict pip-audit. These are CI results for the core requirements and analytics profile, not an independent VAPT or all optional integrations.

RC13 adds a separate native Ubuntu 24.04 rehearsal in a disposable GitHub-hosted runner. It provisions two PostgreSQL 16 clusters with verified TLS and pgAudit; builds an offline wheelhouse; stages the actual native installer; prepares the schema; starts systemd Gunicorn and Nginx; checks HTTPS readiness, static assets and protected metrics; collects a real pgAudit SELECT; checks policy alerts, heartbeat and replay deduplication; sends 400 synthetic events in four concurrent clients; then verifies a signed logical backup and restores into a different cluster, checking restored event counts. Only synthetic data and disposable credentials may be used. This workflow is not intended to run on a real server. A failure blocks qualification; check the actual workflow result and artifacts.

## Production approval criteria

- Validate the intended installation, upgrade and rollback with the actual operating system, certificates, network boundaries and dependency lock; scan all enabled optional components and OS packages.
- Certify live collector audit completeness for each enabled vendor/version and validate RBAC, MFA, identity providers and enabled gateway/masking policies.
- Perform sustained representative load and outage testing, external archive/retention validation and independent recovery, failover and fencing rehearsals. The small concurrency smoke test establishes neither capacity nor an availability SLA.
- Complete independent VAPT and remediation, use an independently trusted publisher key to sign the source manifest, and obtain operator pilot and change approval.

Do not label universal database firewall, native MySQL/MariaDB wire enforcement, runtime lineage, remote fleet management or distributed retention as complete. See FEATURE_STATUS.md. No new migrations; preserve keys and data on upgrades. The CI lab does not approve production use, especially for sensitive or regulated data.
