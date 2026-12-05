# DataManOne 1.0.0-rc.1

This is a release candidate, not a production approval. No migration changes from v0.9. Single GPL-3.0 edition; all prior features retained. The restricted PostgreSQL gateway is not a transparent multi-database firewall.

## Verify source before installing
From the clean extracted project root:

```
python -m operations.release verify
```

The supplied SHA-256 manifest detects changed, missing and unexpected source files. It excludes runtime/cache directories. It is **unsigned** and does not authenticate the publisher. Verify the downloaded ZIP against the separate SHA-256 file obtained through a trusted channel. Checksums are not signatures. For your own release process, use a separate trusted Ed25519 key and clean staging tree. Never place private keys, secrets, logs or databases in that tree. Verify source before signing and use an independently distributed public key. For example:

```
python -m operations.release manifest
python -m operations.release sign --private-key /secure/path/release-key.pem --encrypted
python -m operations.release verify --public-key /trusted/path/release-public.pem
```

The signing command requires cryptography. Use an encrypted PEM key supplied by your release authority; without `--encrypted` the key must be unencrypted. This package contains no signing private key or trusted publisher signature. Never sign a tree that has not been reviewed.

## Upgrade / validation
Back up configuration, signing and MFA keys, database, collector spools and external archive receipts. Restore a staging copy and stop workers before upgrading. Do not run demo_data on production. See V09_UPGRADE.md for retention and HA specifics.

In a clean Python 3.12 virtual environment, install requirements.txt and requirements-analytics.txt (needed by the standalone suite). Then:

```
python -m operations.validate_release --out /tmp/dmo-release-validation.json
```

On Windows use a new path outside the source tree such as `C:\\Temp\\dmo-release-validation.json`. The runner strips DMO deployment settings and uses an isolated temporary SQLite database. It executes standalone tests, Django checks, migration drift detection, migration, Django integration tests and collectstatic. It stops database-dependent gates after failures, records pass/fail/not-run, and returns nonzero unless every development gate passes. It never declares production approval. Existing v0.9 PostgreSQL CI is retained for a separate real PostgreSQL database job. Run it in a disposable CI lab; check migration consistency before deployment. Do not run tests against production credentials.

## Release evidence and SBOM
In the actual clean deployment virtual environment, after installing chosen dependencies:

```
python -m pip check
python -m operations.release sbom --out /tmp/dmo-python-sbom.json
```

The CycloneDX 1.5 inventory enumerates installed Python distributions (not dependency edges, OS packages, container layers, or packages that have not been installed). Use a full dependency/container/OS scanner for production. The CI workflow generates a Python inventory and runs pip-audit; it is supplied but not run in this build. Findings require review and remediation before release. Pin and audit production dependency builds using your approved mirror or wheelhouse. No audited dependency lockfile is supplied; requirements remain version ranges. Optional profiles need their own audits.

## Privacy and payload changes
All dynamic Django responses now receive private/no-store headers, including redirects and errors that pass through middleware. Static files served directly by Nginx are unaffected. Collector JSON is UTF-8 only, rejects duplicate keys, non-finite numbers, lone surrogate code points and excessive depth/node counts. Heartbeat must be `{}`. Native Gunicorn and Nginx example access logs omit query strings. The default Nginx example strips identity-gateway headers; for an external identity gateway use a separately reviewed configuration that overwrites the header with the authenticated assertion and isolates the origin. Do not log headers or query strings at upstream ingress, APM or error logging systems. Review all custom proxy configurations. These templates have not been exercised with live Nginx/Gunicorn.

## Performance and release criteria
`python -m operations.benchmark --count 100000` is an in-process synthetic normalization microbenchmark, not ingestion or a database benchmark. See RC1_NORMALIZATION_BENCHMARK.json. Before production, measure end-to-end ingestion, storage, queue lag, concurrent portal usage and database overhead against a realistic staging workload. Perform authenticated native-client tests, live collector tests, tenant isolation review, fenced PostgreSQL failover, restoration drills, external retention tests and independent VAPT; resolve high and critical findings. Use an external cluster manager and explicit WORM governance; never promote or purge automatically outside the documented safeguards.
