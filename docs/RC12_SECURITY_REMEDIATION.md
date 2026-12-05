# RC12 — CI-driven security remediation

RC11 commit `224e1a3431b5ea5e5779d28c97ef3871a0ce0daa` passed the standalone, Django, SQLite and PostgreSQL CI tests and the Django ingestion benchmark. Release validation failed at the Bandit and dependency audit gates. See GitHub Actions runs 47537607907 and 47537607843.

## Changes

- Raise the cryptography floor to 51.0.1, within major version 51. RC11 installed 48.0.1; the audit reported PYSEC-2026-3552, PYSEC-2026-3553 and PYSEC-2026-3554 twice each. The new constraint excludes the affected version. Re-run the strict dependency audit to establish the result.
- PostgreSQL protection plans validate all identifiers before use and use a fixed SQL template. Mask expressions come from a closed set. OFFSET 0 makes the view non-automatically-updatable. Regression tests exercise malformed identifiers and mask modes. DBA review of effective permissions remains mandatory.
- Use HTML text escaping for PDF cells rather than an XML-module import; replace the fixed development key with a process-local random key (set DMO_SECRET_KEY explicitly for persistent development sessions); rename the synthetic audit marker.
- Bandit B404/B603/B606 annotations are limited to reviewed local subprocess and exec sites, not a global skip. These commands are fixed validation commands, allowlisted recovery tools, or trusted local administrator configuration, never arbitrary remote commands. Trusted operator-owned paths/configuration and service accounts remain required. All other findings continue to fail the security job.
- Verify the source manifest in CI and require strict dependency auditing.

## Release gates

RC12 is a candidate, not production approval. Re-run every CI gate with the new dependency. Independent VAPT, live connector completeness, production TLS/identity checks, load testing, backup/restore and HA drills, deployed OS/dependency audits, trusted signing and operator pilot approval remain required. No new migrations. Existing database and keys must be preserved during upgrade.
