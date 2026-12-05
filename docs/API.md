# Collector API v1

All endpoints are POST with `Content-Type: application/json` and `Authorization: Bearer <token>`. Use TLS with certificate verification. Tokens bind to a single active asset and collector; tenant/asset identity is derived on the server, never trusted from the request. Disable agent to revoke token. No redirects followed by the collector.

`/api/v1/collector/events/` accepts 1–500 objects (2 MiB maximum body). Example:

```json
[
  {"source_id":"9ca1f15a-6d55-4a5f-8d3a-117c540c8ce7", "occurred_at":"2026-12-05T12:00:00Z", "database":"lab", "db_user":"reporting", "app":"test", "client_ip":"192.0.2.5", "session":"abc", "operation":"SELECT", "object_name":"public.patient", "status":"unknown", "rows":15000, "duration_ms":null}
]
```

Only source_id and occurred_at are required; operation defaults to UNKNOWN, status defaults to unknown, unknown numeric fields remain null. Timestamp must include UTC offset. Operation uses uppercase ASCII letters/digits/spaces/underscore and starts with a letter. No SQL string, parameters, result rows or arbitrary metadata are accepted. Fingerprint is derived centrally from operation and object name, not full SQL shape. Response: `{"accepted":1,"duplicates":0}`. Resend same ID on retry. 400 invalid payload, 401 invalid/revoked token, 413 large payload. Exact event ordering is not guaranteed. Dedupe lasts as long as event IDs are retained.

`/api/v1/collector/inventory/` accepts `{ "database":"lab", "columns":[{"table":"public.patient", "column":"mobile"}], "settings":{"ssl":"on"} }`. Up to 5,000 columns, 2 MiB; settings whitelist: ssl, log_connections, log_disconnections, shared_preload_libraries. Raw values and credentials forbidden. `/api/v1/collector/heartbeat/` accepts `{}` and updates last_seen.

Other database engines may submit normalized JSONL through the collector; this is not a claim that their proprietary audit protocols are implemented.
