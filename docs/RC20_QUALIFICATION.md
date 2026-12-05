# RC20 — Evidence-bound native qualification

RC19 passed GitHub Actions runs 47545416928, 47545416925 and 47545416936, including controlled single-host physical PostgreSQL replication and promotion. RC20 binds the native lab report to the current Git commit, version and source manifest digest and checks the required deployment, TLS, pgAudit, load, recovery, rollback, dependency, HTTPS and HA fields. Missing, inconsistent, failed or wrongly typed evidence causes the native job to fail. The check does not authenticate an external report; obtain artifacts from the matching trusted workflow run. Neither this check nor a successful workflow grants production approval. No new migrations.

## Supported pilot scope

Start with the native Ubuntu 24.04 x86_64 / Python 3.12 / PostgreSQL 16 monitoring profile on an isolated staging system using synthetic data. CI exercised this profile, including a short workload and controlled single-host promotion; it did not establish production throughput, uptime, cross-host fencing or universal database compatibility. Other integrations and enforcement capabilities remain subject to their documented limitations.

## Release owner checklist

1. Freeze the candidate commit and confirm all three workflows passed on that exact commit. Download the CI evidence before its retention expires. Verify source integrity and sign the source manifest with an independently trusted publisher key outside the tree.
2. Repeat installation and upgrade on the intended server, with trusted certificates, production secrets, MFA, restricted network paths and independently verified dependencies. Audit OS packages and every enabled optional profile.
3. Verify audit completeness for actual database versions, tenant isolation and authorization, and run representative sustained load, disk pressure and recovery tests. Validate off-host encrypted backups, restore, RPO/RTO and fencing with the real infrastructure.
4. Obtain independent VAPT, remediate findings and repeat affected checks. Record operator and security approval for the explicitly defined deployment scope before processing sensitive data.

Do not create more release candidates solely to change a version number. Fix specific failures or missing acceptance criteria, then rerun qualification. Do not publish a stable production claim solely because CI passes. Trusted publisher signing, independent VAPT and the deployment owner's acceptance require external participation.
