# RC48 — Multi-asset workload rehearsal

RC46 passed all qualification workflows and became main. RC47 application and release checks passed before RC48 staging; its native lab remained pending.

The disposable native lab adds four independently authenticated collectors, four assets and two organisations. Each collector sends ten consecutive 100-event HTTPS requests with no intentional pacing, then replays its last batch. All assets deliberately reuse the same 1,000 source UUIDs; the database must retain 4,000 unique asset-scoped events, reject all 400 replayed events as duplicates, preserve the expected source IDs and object names per collector and produce scoped policy alerts. The same data is covered by the existing rollback and recovery digest checks.

Separate timing records all 40 initial and four replay request durations, elapsed wall-clock time, throughput and nearest-rank p50/p95/p99 latency. A separate before/after PostgreSQL capacity sample measures relation growth, database growth and WAL position. Evidence recomputes the measurements and rejects missing, invalid or inconsistent samples. The old 12,000-event paced load remains unchanged. The rollback baseline advances to qualified RC46, with no native contract exceptions.

These are bounded synthetic, single-host measurements, not production capacity or service-level guarantees. The workload does not establish representative enterprise traffic, external transport capacity, independent VAPT or cross-host failover. No new mandatory dependency or schema migration. Actual RC48 runtime results and complete artifact verification remain required.
