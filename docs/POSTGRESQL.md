# PostgreSQL auditing

Target PostgreSQL 15+ with the matching pgAudit extension version; verify compatibility and supported settings in your own environment. Official upstream: https://github.com/pgaudit/pgaudit and https://www.postgresql.org/docs/current/runtime-config-logging.html.

For an authorised isolated lab, install the matching distribution package. Add pgAudit to the existing `shared_preload_libraries` list (do not overwrite other required libraries); a restart is generally required. Run `CREATE EXTENSION pgaudit` in relevant databases before enabling audit logging. Use a change window, review performance overhead, and back up configuration first.

Example settings (adjust to your PostgreSQL version and audit requirements):

```conf
logging_collector = on
log_destination = 'jsonlog'
log_timezone = 'UTC'
log_connections = on
log_disconnections = on
pgaudit.log = 'read,write,ddl,role'
pgaudit.log_relation = on
pgaudit.log_parameter = off
# Supported pgAudit versions only:
pgaudit.log_rows = on
```

Use configuration reload/restart as required by each setting. The sample uses jsonlog for escaped multiline messages, not arbitrary plain text. Verify your actual log directory and file names. pgAudit logs statements by default; source logs may contain sensitive literal values even with parameter logging disabled. Consider supported statement-logging controls if your audit requirements allow it. Never ship raw source logs to DataManOne. pgAudit is best-effort and not transactional. A logged statement is not proof of success, committed changes or actual data exfiltration. Row counts are unavailable unless supported and enabled; unknown values stay unknown.

The pg-json adapter accepts timezone-aware PostgreSQL JSON records with pgAudit messages and specific connection/authentication records. The pg-csv adapter handles single physical line CSV records; use JSON or pre-normalise multiline CSV. MySQL Enterprise audit JSON is only a limited adapter for line-separated objects, explicit timezone and supported connection/general events, not a turnkey live integration. Convert arrays and other vendors' audit exports to the normalized schema. Vendor audit plugins may require separate licences.

## Inventory

Install `requirements-agent.txt` only if the read-only inventory tool is needed. On a controlled host, provide a least-privilege DSN via `DMO_INVENTORY_DSN`, require `sslmode=verify-full` with a trusted root CA for remote connections, and provide `DMO_AGENT_TOKEN` securely.

```bash
python -m agent.inventory --server https://security.example.org
```

The tool queries accessible information_schema column metadata and an explicit pg_settings allowlist, not row values. Limited privileges can limit coverage. Findings are heuristic and need analyst review; findings are not automatically closed when a setting changes. Classifications require analyst review before sensitive access alerts are enabled for that object.
