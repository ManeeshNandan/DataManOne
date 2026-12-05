# RC5 controlled agent lifecycle

This release retains RC4 and does not introduce new Django migrations. Back up the portal database, encryption keys, existing agent configuration, credentials, certificates and spool. Run `python -m operations.release verify` on the extracted source before changing it. Install requirements and run `python -m operations.validate_release --out ../rc5-validation.json` in a non-production lab.

## Trust model and setup

The lifecycle manager is POSIX-only and runs from a **separate trusted maintenance installation and interpreter**, never the candidate release. Use one dedicated least-privilege service account. Create private 0700 directories owned by it; do not place state or a release inbox in a public writeable directory. The inbox is a delivery boundary, not a command channel. Protect the local JSON configuration and public signing keys from modification. The existing collector spool must be stored outside all version directories. Provide a locally configured restart command and a health command that verifies the actual service is healthy; the included heartbeat only verifies portal authentication and does not prove collection continuity. Use a locally maintained health wrapper that also verifies process and collector progress. No shell is invoked by the lifecycle manager. Do not give the service account arbitrary sudo rights. The example user unit assumes a working user service manager and agent service.

Initialize the release root with `releases/<numeric-version>/` containing a previously verified trusted agent release and `current` pointing to `releases/<numeric-version>`. The signing manifest uses a numeric agent version (e.g. 1.0.5), independent of the portal's RC version. The signed ZIP must contain `agent/collector.py` at its root. Install runtime dependencies separately into a trusted environment. `release-watermark.json` is private local state; do not remove it to allow older packages. Local administrator-controlled rollback is possible using the existing release tool, but the lifecycle manager will refuse replay of a version at or below the recorded highest attempted verified version. A crash during staging before activation can leave an unused release directory: inspect and remove it only after verifying it is not current or journal-referenced. Never share release roots among unrelated agents.

Initialize the identity root with `identities/<current-cert-fingerprint>/client.pem` and `client.key`, private files from an already enrolled identity, and `current` pointing to that identity. Configure `DMO_AGENT_CERT` and `DMO_AGENT_KEY` to stable paths under `current`, and configure verified server TLS (`DMO_SERVER_CA` for the heartbeat). Keep old certificates and keys protected until rollback is no longer necessary. The CA is a pinned, direct issuer; certificate validation does not support arbitrary intermediate chains. Expired identities require operator-assisted recovery.

## Certificate renewal

```
python -m agent.renewal --root /var/lib/datamanone/identity --agent lab-01 --ca /etc/datamanone/client-ca.crt status
python -m agent.renewal --root /var/lib/datamanone/identity --agent lab-01 --ca /etc/datamanone/client-ca.crt prepare
```

Within the configured renewal window the tool generates a fresh key and CSR in `pending`; repeated prepare calls reuse that request. Transfer only `request.csr` to the trusted approval/CA host. Use the existing `agent.enrollment authorize` and `agent.enrollment enroll` commands; see V08_UPGRADE.md. Approve the new fingerprint in the portal and reverse-proxy configuration alongside the old one before activation. Transfer the returned certificate, never the private CA key. Use `agent.renewal ... activate --certificate /path/to/approved.crt --config /path/to/local-service.json` where the local JSON contains only `restart`, `health`, `timeout` from the example service block. The certificate must match the pending key and CSR identity, be signed by the pinned CA, have client authentication purpose and extend the old validity. Activation switches a symlink atomically, restarts and checks health; on error it switches back and tries to restore old service health. Only after acceptance is pending state cleared. The previous identity is retained; revoke and remove it only after successful validation and overlap review. CRL distribution is not automatic. Signed renewal approval and transfer still need an operator or external trusted workflow.

## Managed signed update

```
python -m agent.managed_update --root /var/lib/datamanone/agent-code --config /path/to/local-service.json apply --package /path/to/agent-package.zip --manifest /path/to/release.json --signature /path/to/release.sig --public-key /path/to/release.pub
```

The locally delivered package is verified against an operator-pinned Ed25519 key and SHA-256/size/version metadata, staged separately and activated only after checks. On health failure the previous pointer is restored and the old service restarted and checked. A crash during activation leaves `activation.json`; use the corresponding `recover` subcommand with the same local configuration. Do not delete the journal to hide a failed rollback. The journal and state are not a backup of the spool or database. Updates do not run dependency installation or arbitrary commands from the manifest.

## Scheduled local lifecycle

Review `deploy/enterprise/agent-lifecycle.example.json` and the example user service/timer. Either section can be set to null to disable it. Deliver the manifest last after the package/signature; replace inbox files atomically using a trusted delivery mechanism. Remove or replace consumed approved certificates before the next renewal window. The timer prepares a CSR when due, activates an approved certificate when present, and applies a higher signed release when present. Failed activation returns an error and keeps the journal if recovery failed. A separate host-level maintenance lock serializes timer work; do not run manual lifecycle commands concurrently with the timer. The example does not install or provision systemd, configure user lingering, approve certificates or fetch remote updates. Verify permissions, restart privileges, portal heartbeat and real collector health in a lab before enabling the timer.

## Limits

No central fleet orchestration, network enrollment server, unattended CA approval, automated revocation distribution, Windows lifecycle switching, signed publisher release, or live service integration is supplied. The timer is a local controlled automation implementation. No production approval.
