# RC40 — Release qualification completeness

RC39 application and release checks passed before staging; native qualification was pending. RC40 explicitly enumerates every required local production-evidence gate. Missing, duplicate, unexpected or non-passing results cannot establish a local pass. The initial manifest digest is recorded and source integrity (including a supplied signature) is rechecked after local validation. A changed source tree or manifest fails the final gate.

Release CI additionally checks the shipped README version, Helm chart version/appVersion and default Helm/Kubernetes image tags against the canonical release version. This is a narrow static field check, not general YAML validation, cluster admission, Helm rendering, container provenance or deployed-image verification. Regression coverage includes incomplete gate sets, version mismatches and source mutation. No new mandatory dependency or migration.

Local success never sets production_approved. Independent publisher signing, live environment-specific connector and gateway testing, representative load, point-in-time recovery, cross-host fencing, independent VAPT and operator acceptance are still required. RC40 is a release candidate, not a stable designation.
