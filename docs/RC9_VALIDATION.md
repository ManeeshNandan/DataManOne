# RC9 validation

231 standalone tests passed (219 inherited, 12 new). The isolated release validator reproduced the passing standalone gate, then stopped because Django is not installed. Django and Psycopg installation was attempted but the package source returned no matching distributions. The optional Django ingestion benchmark was also attempted and failed before migration with a missing Django dependency. Two new Django integration tests (add-on query count and atomic invalid-batch rejection) remain unexecuted. No new migrations.

Actual synthetic collector benchmark: 10,000 generated records captured to SQLite spool, sent using the real Client over local HTTP to an ID-only SQLite fixture, 10,000 unique IDs stored, zero pending, one replay deduplicated. Capture 0.412977 s; delivery 0.925881 s; combined 7,469.05 events/s; p95 batch latency 21.691 ms. No real Django, TLS, full event storage, policy processing or concurrent-agent load in this benchmark. Timing is host-specific. Nine synthetic export compatibility checks passed. No live vendor database validation or production capacity claims.

Python syntax, deployment YAML and shell syntax and source/ZIP integrity were checked at packaging. See RC9_COLLECTOR_BENCHMARK.json, RC9_COMPATIBILITY.json, RC9_TEST_RESULTS.txt and RC9_GATE_RESULTS.json. No independent VAPT or trusted publisher signature; not approved for production.
