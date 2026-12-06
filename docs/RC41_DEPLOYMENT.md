# RC41 — Native database role boundary

RC39 passed all qualification workflows and was promoted to main. RC40 tests and release validation passed before staging; its native qualification was pending.

The default native PostgreSQL runtime check now rejects cluster-wide privilege attributes (superuser, create role/database, replication, bypass RLS) and membership in selected powerful predefined roles, directly or transitively, for the authenticated or effective user. Checks use the actual connected database and return fixed diagnostic labels, not role names or credentials. Writable primary and TLS checks remain mandatory. The application's own database ownership for the existing migration workflow is not changed.

The disposable Ubuntu/PostgreSQL CI lab exercises the clean role, a direct CREATEDB grant and transitive pg_read_all_data membership; both excessive grants must be rejected with the expected diagnostic. The lab revokes its temporary grants, rechecks the role, and proceeds with the existing preparation and runtime qualification. Native evidence requires all four checks. Unit tests cover invalid response types, excessive privileges and missing or false evidence.

This is a conservative native profile guard, not an exhaustive effective-privilege audit or continuous authorization monitor. Custom grants, cross-database access, role ownership, database functions, migration/runtime role separation and later privilege changes require site review. No new dependency or migration. Kubernetes runtime, live multi-host failover, independent VAPT, publisher signing and production-owner acceptance remain outstanding.
