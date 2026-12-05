# RC10 – security hardening and release evidence

Not production approved. All RC9 modules retained. No new database migration.

## Breaking MFA enrollment change

RC9 exposed the initial TOTP secret to a user authenticated only by password. RC10 never displays it in a browser. Existing enabled MFA records retain their secret and recovery codes. Previously pending (disabled) records without the new provisioning marker cannot enroll and must be provisioned anew. The encrypted-secret field uses an `oob-v1:` prefix for pending operator-provisioned records; successful first verification stores the regular encrypted token. Do not roll back this security change without assessing pending enrollments. Previously exposed secrets for already-enabled accounts need separately managed rotation if compromise is suspected. Existing sessions should be revoked as part of a security-sensitive upgrade.

With the existing local MFA environment (`DMO_LOCAL_MFA=1`, original `DMO_MFA_KEY`) loaded securely, a trusted operator verifies the user's identity through a separate channel, then runs this on a POSIX host in a private directory accessible only to that operator. Do not use a shared or source-code directory. Example:

```sh
mkdir -m 700 /secure/mfa-enrollment
python manage.py dmo_mfa_provision --username your-user --confirm-identity --out /secure/mfa-enrollment/user-secret.txt
```

The command writes a new mode-0600 file, never prints the secret, refuses enabled or already-provisioned users, and records an application audit entry. Deliver the key via a verified confidential out-of-band channel, not ordinary email or chat. Remove the provisioning copy under your organisation's secret handling policy. The user enters the secret in an authenticator application (SHA-1, six digits, 30 seconds), signs in and supplies the current code. Recovery codes are shown once. Provision the first administrator before enabling browser access with local MFA. There is no automatic reset or unattended enrollment. Do not disable MFA merely to bypass provisioning. Initial secret file and DB record are separate resources; a process crash can leave an orphan file, which operators must protect and investigate. POSIX file helper assumes a trusted local operator directory; do not run on shared untrusted filesystems.

## Review evidence

```sh
python -m pip install bandit pip-audit
python -m operations.security_review --online --out ../rc10-security
python -m operations.validate_release --out ../rc10-validation.json
```

Use a dedicated, isolated lab virtualenv, not production. The limited AST review checks selected literal dynamic-code execution, pickle, shell invocation, unsafe YAML and disabled TLS patterns; it cannot detect aliases, arbitrary dataflow, logic vulnerabilities or all secret leaks. Bandit results require review; nonzero returns are not classified as clean. pip-audit checks the installed environment, not all optional dependency sets or OS/container packages. Online audit is opt-in. The runner excludes test and migration files from the limited AST review and Bandit scanning of `dam/tests.py` and `dam/migrations`. It does not attack any external system. The GitHub Actions security job is supplied but has not executed here. Do not commit scanner output containing sensitive details.

## Release gate

Independent VAPT, live Django tests, database/proxy interoperability, performance under concurrency, backup/restore and infrastructure failover remain mandatory for a production deployment. See feature status and validation for exact results. A checksummed archive is not a trusted publisher signature.
