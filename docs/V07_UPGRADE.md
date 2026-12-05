# v0.7 — typed query protection and persistent analytics

This is an incremental development release of the same open-source project. Before upgrading, back up the database, environment, keys, agent spools and report data. Test on an isolated restored copy. Do not deploy to confidential production systems until validation is complete.

## Upgrade

```sh
python -m pip install -r requirements.txt
python -m pip install -r requirements-analytics.txt
export DMO_DEBUG=1 # local lab only; preserve production settings in production
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate --plan
python manage.py migrate
python manage.py test dam
python -m unittest discover -s tests -v
python manage.py collectstatic --noinput
```

Migration 0008_online_baseline creates a new table; no destructive schema operation is intended. Django installation was unavailable during build, so the migration and integration tests have not been executed. Verify on a supported Django/PostgreSQL test instance. For rollback, restore the validated backup rather than assuming downgrade migrations preserve model state.

## Restricted PostgreSQL wire gateway

See deploy/enterprise/wire-catalog.example.json. The existing mTLS gateway now supports Parse/Bind/Describe/Execute with explicitly catalogued text parameters (`text`, `int4`, `int8`, `bool`, `uuid`). The SQL must be a reviewed exact allowlisted query with native PostgreSQL `$1`, `$2`, etc. and explicit casts, for example `SELECT record_id, email FROM dmo_protected.masked_records WHERE record_id = $1::int8 LIMIT 100;` with `parameters: ["int8"]`. The catalog administrator must verify that queries cannot access other tenants' data for any allowed parameter value, use least-privilege accounts, enforce source-side row restrictions and review masks. A role match alone does not enforce row-level tenant isolation in the backend.

Text parameter types are validated, values are bounded (16 parameters, 4096 bytes each), SQL NULL is supported, and supplied values are passed separately to psycopg 3.2+ RawCursor. No string interpolation; query parameters are not logged by the gateway. Source database audit settings may separately log values. Parameterized entries are denied on Simple Query. Binary formats, partial portal reads, arbitrary queries, transaction passthrough, and transparent driver compatibility remain unsupported. Text-only result metadata is intentional. Existing parameter-free entries still work. See https://www.psycopg.org/psycopg3/docs/api/cursors.html for RawCursor.

## Persistent baseline add-on

Enable `online_volume` (Persistent online row-volume baseline) under Add-ons for an organisation. It starts disabled. Model state is stored transactionally in OnlineBaseline, separately for each asset/database/user/operation/object combination (stream identifier hashed). Only successful events with row counts train. The first 30 eligible observations seed a robust log-volume baseline. Later observations are scored before update; detected anomalies are not used for training. Duplicate source events do not update the state. Equal or older timestamps and events more than five minutes in the future do not train. These events remain in normal audit storage and other configured detectors still run. Existing historical data is not automatically replayed. Many pgAudit records have unknown execution status; these do not train the online detector. Use the existing retrospective detector for such events as appropriate.

The current cap is 10,000 streams per asset; new streams above the cap are not evaluated by this add-on. Each state stores a small bounded seed and summary, not raw SQL. Model state persists beyond audit event retention and disabling the add-on does not erase existing baselines. Administrators should govern aggregate retention and reset explicitly; an automated model lifecycle UI is not yet supplied. Per-asset locking requires PostgreSQL concurrency testing and may constrain throughput. Do not enable this in high-volume production before benchmarking.

## Column dependencies

The PostgreSQL native metadata collector emits `column_dependencies` alongside prior snapshots. It uses system catalog foreign-key column pairs and information_schema.view_column_usage to record observed dependencies. View references point from a view to a referenced input column; they are not verified output-column derivations. Metadata visibility depends on collection role permissions and version. Snapshots use the existing 5,000-row cap and mark larger sets incomplete. Select the new kind in Governance > Lineage. The portal remains organisation-scoped. Exact data movement and cross-engine lineage remain pending.

## Collector acknowledgements

File spool, polling and Redis ACL collectors now reject negative, boolean, missing, fractional and count-mismatched acknowledgements rather than advancing checkpoints. Retain spool/checkpoint data during upgrades. A successful acknowledgement still means acceptance by the configured transport, not necessarily end-to-end archival (Kafka broker acknowledgement is not database commit).

## Validation

76 standalone tests passed, including 11 new tests. Two new Django integration tests are included but not executed. Live database, cloud, native-client and identity testing, VAPT and load/failover benchmarks remain required. See VALIDATION.md and FEATURE_STATUS.md.
