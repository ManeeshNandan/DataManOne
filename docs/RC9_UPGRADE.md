# RC9 — collector performance and compatibility

Single GPL-3.0 edition. No new migrations; preserve the RC8 database, secrets, spool and certificates. Apply migrations through 0009 in a lab. Verify source hashes before installation; the manifest is not a trusted publisher signature.

## What changed

- HTTP collector batches remain capped at 200 records and now additionally fit the exact 2 MiB encoded JSON ceiling. Oversized single events fail without acknowledging or deleting them. An incomplete acknowledgement preserves the entire attempted prefix. This change applies to `agent.collector.Spool.flush`, not all polling adapters or arbitrary integrations. Broker-specific limits may be smaller.
- Built-in and plug-in add-on decisions use one organisation settings snapshot per ingestion batch, avoiding repeated add-on lookups; per-event detection, idempotency and database transactions are retained. Configuration changes take effect on the next batch. The Django performance impact is unmeasured.
- MySQL audit status values must be integers to establish success or failure. Boolean false is no longer interpreted as success by Python equality with zero. Other unrecognised values remain unknown.
- Nine synthetic export-format checks assert operation and outcome semantics and absence of a synthetic SQL literal. Not a vendor version compatibility certification.

## Benchmarks

From the project root in an isolated lab:

```
python -m operations.ingestion_benchmark --count 10000 --out ../collector-benchmark.json
python -m operations.compatibility
```

The first benchmark creates synthetic JSONL, exercises the actual collector and durable SQLite spool, delivers through real loopback HTTP to a synthetic ID-only SQLite receiver and verifies acknowledgement/deduplication. It never points at a remote server. No Django, production TLS, detection, audit row storage or concurrent agents in the fixture. Capture and delivery run sequentially; timing excludes fixture creation and retry verification. No production throughput claim.

```
python -m pip install -r requirements.txt -r requirements-analytics.txt
python -m operations.validate_release --out ../rc9-validation.json
python -m operations.ingestion_benchmark --django --count 1000 --out ../django-benchmark.json
```

The Django mode runs migrations in a temporary SQLite lab using isolated release settings and then uses Django's test client to run the actual collector view, detection and database writes. It measures initial unique writes, batch latency and SQL statement count; checks retry deduplication and at least one alert. It does not test network, PostgreSQL or concurrent clients. The temporary lab is removed. CI now includes this benchmark; no CI run is claimed.

## Deployment validation still required

Use RC8 native deployment instructions; never run a load test on production. In an authorised disposable staging cluster, validate real pgAudit, MySQL/MariaDB, SQL Server, Oracle, MongoDB, ClickHouse and cloud exports against version-specific audit documentation. Verify failed/successful/unknown outcomes, log rotation, source timestamps, loss/replay handling, metadata privacy, and overhead under representative workload. Record engine version, audit setup, events generated vs received, latency percentiles, sustained rate, CPU/RAM/disk, and recovery under outages. Test each optional integration independently. Existing tests for SQLite metadata do not establish live support for other engines.

No new migration in RC9. Django/Psycopg and live databases remain unavailable in the build environment. RC9 is not a production-ready release.
