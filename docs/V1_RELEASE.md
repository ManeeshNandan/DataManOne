# DataManOne v1.0.0 — release and installation guide

## Release boundary

This is the feature-frozen final-version source. The stable designation applies only after the exact final commit passes all three workflows, all original evidence archives pass the assessment, and the release is published. RC61 passed all 17 jobs and its 15 archives were independently hash-verified. RC61 is the rollback baseline, not a substitute for final-version evidence.

The supported reference profile is Ubuntu 24.04 LTS, Python 3.12, PostgreSQL 16 with native pgAudit, Django 5.2 LTS, Gunicorn, Nginx, systemd and HTTPS. The native lab uses synthetic data and a single disposable host. The application supports documented database monitoring, portal, retention and limited gateway behavior. Other engine support is restricted to the qualified profile in FEATURE_STATUS.md. Docker/Helm/Kubernetes files are example templates, not certified multi-node deployments.

## Install and validate

For local evaluation, follow the README development quick start, using SQLite and synthetic demo data only. For native staging, provision a dedicated host, PostgreSQL event-store database with restricted role and verified TLS, domain and server certificate, private reviewed environment configuration, and an independently obtained trusted wheelhouse. Keep signing keys and environment secrets outside the checkout.

From a clean source checkout:

    python -m operations.release verify
    python -m operations.release verify --public-key /trusted/publisher.pem --publisher-sha256 EXPECTED_LOWERCASE_SHA256

The second command is appropriate only if a detached signature and independently trusted publisher key/pin have been provided. An unsigned integrity check is not publisher authentication.

Follow RC8_UPGRADE.md and deploy/stage-native.sh for the fresh staging profile. Use the locked native Python 3.12 dependency inventory and verified wheelhouse; the staging helper itself installs the base requirements from the supplied wheels, so separately verify the installed lock profile. The fresh helper refuses pre-existing service paths. Review the generated Nginx/systemd files and private environment before explicitly running the preparation unit (schema and static assets) and starting services. Check HTTPS readiness, local MFA, tenant boundaries, collector heartbeats, alert policy and disk/spool monitoring. Do not process real regulated data until the site approval criteria are met.

## Upgrade and rollback

Do not run the fresh installer against an existing deployment. Preserve private environment, certificates, signing keys, collector credentials, database backup, WAL/archive and service configuration. Verify both exact source trees and independent publisher trust where available. Use the read-only compatibility planner:

    python -m operations.upgrade_plan --previous /trusted/previous --candidate /trusted/1.0.0

The final release has no new migrations or mandatory dependency changes from RC61. A same-schema candidate is not an automatic upgrade guarantee. Rehearse on a separate environment and verify readiness, event counts/digests, permissions and recovery. In the approved maintenance window stop application writers, switch reviewed code paths with the matching environment, restart and verify. Keep the previous code and backup available; if rollback is needed, stop writers, restore the prior reviewed path and confirm health and data integrity. Do not reverse schema migrations or restore data blindly. The final native lab must exercise actual RC61 rollback/re-upgrade with unchanged rows and configuration.

## Publication checklist

1. Freeze exact final commit and confirm README, manifest, Helm and Kubernetes version fields are all 1.0.0.
2. Require successful first-attempt push workflows Tests, Release validation and Native production lab for that exact commit. Verify 13 + 3 + 1 jobs, 15 original archives, sizes, SHA-256 digests and selected report contracts.
3. Use an authenticated, trusted GitHub CLI in an exact verified checkout. Collect evidence outside the source tree:

       python -m operations.collect_ci_evidence --commit EXACT_COMMIT --tests-run TEST_RUN --release-run RELEASE_RUN --native-run NATIVE_RUN --destination /private/new-evidence

4. Resolve any failed or incomplete evidence; do not label a failing commit stable. Promote only by a checked fast-forward from current main. Confirm the final commit on main and no existing conflicting v1.0.0 tag.
5. Publish the GitHub release tag v1.0.0 targeting the exact qualified commit. From an authorized GitHub CLI environment, after the above checks, the owner can use:

       gh release create v1.0.0 --repo ManeeshNandan/DataManOne --target EXACT_COMMIT --title "DataManOne v1.0.0" --notes-file CHANGELOG.md

   Never move an existing release tag or use force. GitHub source archives are source distributions, not a built container image or a signed installer. Record the commit and source manifest digest in release notes; preserve evidence independently. If a trusted publisher signs the manifest, distribute the detached signature and key fingerprint separately and verify before use.

## Known limits and production acceptance

Stable software scope is distinct from production certification. No claim of universal firewall enforcement, full vendor audit parity, remote immutable archive qualification, production-scale throughput, cross-host HA/fencing, certificate-authority rotation, CRL/OCSP, external IdP/relay qualification, or enterprise feature parity. The Kafka lab is single-host even though all its listeners use mTLS. The restricted gateway does not transparently intercept arbitrary SQL or every driver. Independent VAPT, actual trusted publisher signing, representative site load, backup recovery testing, external infrastructure validation and owner approval remain necessary before sensitive production use.

Future feature work belongs in a separate development branch and subsequent version; v1.0 maintenance is limited to security and defect fixes.
