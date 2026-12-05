#!/usr/bin/env bash
# Disposable Developer Edition test instance only. Never run against a real database.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DMO_SQLSERVER_CONTAINER:-} =~ ^[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d /tmp/dmo-sqlserver.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
# -C is limited to this isolated service container; not a production TLS configuration.
sql() { docker exec -i "$DMO_SQLSERVER_CONTAINER" sh -c 'export SQLCMDPASSWORD="$MSSQL_SA_PASSWORD"; exec /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -b -h -1 -W -w 65535'; }
for attempt in $(seq 1 60); do
    if printf 'SET NOCOUNT ON; SELECT 1;\nGO\n' | sql >/dev/null 2>&1; then break; fi
    sleep 2
done
printf 'SET NOCOUNT ON; SELECT 1;\nGO\n' | sql >/dev/null
docker exec "$DMO_SQLSERVER_CONTAINER" mkdir -p /var/opt/mssql/dmo-audit
sql <<'SQL'
SET NOCOUNT ON;
CREATE DATABASE dmo_connector;
GO
USE dmo_connector;
CREATE TABLE dbo.sample (id int PRIMARY KEY);
CREATE USER dmo_denied WITHOUT LOGIN;
DENY SELECT ON dbo.sample TO dmo_denied;
GO
USE master;
CREATE SERVER AUDIT dmo_ci_audit TO FILE (FILEPATH='/var/opt/mssql/dmo-audit/') WITH (QUEUE_DELAY=1000, ON_FAILURE=FAIL_OPERATION);
ALTER SERVER AUDIT dmo_ci_audit WITH (STATE=ON);
GO
USE dmo_connector;
CREATE DATABASE AUDIT SPECIFICATION dmo_ci_spec FOR SERVER AUDIT dmo_ci_audit
ADD (SELECT ON OBJECT::dbo.sample BY public), ADD (INSERT ON OBJECT::dbo.sample BY public) WITH (STATE=ON);
GO
INSERT INTO dbo.sample VALUES (1);
SELECT 'DMO_RAW_QUERY_MARKER', id FROM dbo.sample;
EXECUTE AS USER='dmo_denied';
BEGIN TRY
    SELECT id FROM dbo.sample;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 229 THROW;
END CATCH;
REVERT;
GO
ALTER DATABASE AUDIT SPECIFICATION dmo_ci_spec WITH (STATE=OFF);
GO
USE master;
ALTER SERVER AUDIT dmo_ci_audit WITH (STATE=OFF);
GO
SQL
# Verify raw marker exists at source without exporting statement content.
marker=$(printf '%s\n' "SET NOCOUNT ON; SELECT COUNT(*) FROM sys.fn_get_audit_file('/var/opt/mssql/dmo-audit/*.sqlaudit',DEFAULT,DEFAULT) WHERE statement LIKE '%DMO_RAW_QUERY_MARKER%' AND object_name='sample';" GO | sql | tr -d '\r[:space:]')
[[ $marker =~ ^[0-9]+$ && $marker -ge 1 ]]
sql <<'SQL' > "$work/audit.jsonl"
SET NOCOUNT ON;
SELECT CAST((SELECT CONVERT(varchar(33),event_time,126)+'Z' AS event_time, sequence_number, file_name, audit_file_offset,
 CONVERT(varchar(170),sequence_group_id,2) AS sequence_group_id,
 session_server_principal_name, server_principal_name, database_name, schema_name, object_name, succeeded, session_id,
 CASE RTRIM(action_id) WHEN 'SL' THEN 'SELECT' WHEN 'IN' THEN 'INSERT' ELSE 'UNKNOWN' END AS action_name
 FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS nvarchar(4000))
FROM sys.fn_get_audit_file('/var/opt/mssql/dmo-audit/*.sqlaudit',DEFAULT,DEFAULT)
WHERE database_name='dmo_connector' AND object_name='sample' AND RTRIM(action_id) IN ('SL','IN')
ORDER BY event_time,file_name,audit_file_offset,sequence_group_id,sequence_number;
GO
SQL
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python manage.py migrate --noinput
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python -m ci.sqlserver_probe "$work/audit.jsonl" /tmp/dmo-sqlserver-evidence.json
