# DataManOne 1.0.0-rc.2 — upgrade and validation

RC2 is a development release candidate. All previous functionality remains in a single GPL-3.0 edition. No new database migration. See RC1_UPGRADE.md for signing, architecture and release tools. This package is checksummed, not signed by a trusted publisher.

## Changes
- Local MFA assurance now expires after one hour and is cleared on every Django login signal, including reauthentication. Existing sessions without a timestamp must verify MFA again. This does not solve initial enrollment takeover risk; enroll users under controlled conditions.
- Every dynamic response, including early middleware denials and redirects, receives no-store, frame denial, MIME sniffing protection and the existing CSP. Test with your browsers, authentication provider and reverse proxy.
- Inventory and snapshot metadata reject control characters and invalid Unicode; duplicate inventory columns are rejected rather than silently processed. Scoped IPv6 strings cannot be stored as portable database IP addresses and are rejected.
- Validation launches child processes using an environment allowlist and temporary home, disables AWS metadata discovery, and uses local email capture. This is **not** an operating system sandbox: filesystem and network permissions remain those of the process. Use an isolated nonproduction host with no credentials.
- The source manifest rejects additional common private file names. It is not a secret scanner; use clean source staging and external secret scanning before signing or publishing.

## Run on a development host
Verify the archive SHA-256 using a separately trusted checksum and run `python -m operations.release verify` in the clean extracted source before modifying it. Create a virtual environment, install `requirements.txt` and `requirements-analytics.txt` from your trusted package source, then run:

```sh
python -m operations.validate_release --out ../rc2-validation.json
```

Use a new output filename each run. The runner requires dependencies installed in the virtual environment (user-site dependencies are disabled). It creates a disposable SQLite database and does not migrate the configured production database. Run it on an isolated development host. If package access is restricted, existing `deploy/build-wheelhouse.sh` and `deploy/install-offline.sh` can prepare and install core wheels on matching platforms; analytics wheels must also be prepared separately for the complete regression suite. Use trusted artifacts only.

After successful lab validation, follow RC1_UPGRADE.md for staging upgrades, backups and external integration validation. Do not run demo data in a production database. Stable release requires live PostgreSQL tests, migrations, collector and gateway validation, performance/recovery drills and independent security testing. All remain pending here.
