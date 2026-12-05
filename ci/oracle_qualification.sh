#!/usr/bin/env bash
# Disposable Oracle Free service only; never run against production.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DMO_ORACLE_CONTAINER:-} =~ ^[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d /tmp/dmo-oracle.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
admin() { docker exec -i "$DMO_ORACLE_CONTAINER" sqlplus -s / as sysdba; }
actor() { docker exec -i "$DMO_ORACLE_CONTAINER" sqlplus -s /nolog; }
admin <<'SQL'
WHENEVER SQLERROR EXIT SQL.SQLCODE
ALTER SESSION SET CONTAINER=FREEPDB1;
CREATE USER dmo_connector IDENTIFIED BY "CiOnly_Actor_2026!" QUOTA 1M ON users;
GRANT CREATE SESSION, CREATE TABLE TO dmo_connector;
CREATE TABLE dmo_connector.sample (id NUMBER PRIMARY KEY);
CREATE AUDIT POLICY dmo_ci_policy ACTIONS SELECT ON dmo_connector.sample, INSERT ON dmo_connector.sample;
AUDIT POLICY dmo_ci_policy BY dmo_connector;
EXIT
SQL
actor <<'SQL' >/dev/null
WHENEVER SQLERROR EXIT SQL.SQLCODE
CONNECT dmo_connector/"CiOnly_Actor_2026!"@//localhost/FREEPDB1
INSERT INTO sample VALUES (1);
COMMIT;
SELECT 'DMO_RAW_QUERY_MARKER', id FROM sample;
EXIT
SQL
if actor <<'SQL' > "$work/failed.txt" 2>&1; then
WHENEVER SQLERROR EXIT SQL.SQLCODE
CONNECT dmo_connector/"CiOnly_Actor_2026!"@//localhost/FREEPDB1
INSERT INTO sample VALUES (1);
EXIT
SQL
    echo 'Expected duplicate key failure' >&2; exit 1
fi
grep -q 'ORA-00001' "$work/failed.txt"
admin <<'SQL' > "$work/marker.txt"
WHENEVER SQLERROR EXIT SQL.SQLCODE
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 VERIFY OFF ECHO OFF
ALTER SESSION SET CONTAINER=FREEPDB1;
SELECT COUNT(*) FROM unified_audit_trail WHERE dbusername='DMO_CONNECTOR' AND object_name='SAMPLE' AND DBMS_LOB.INSTR(sql_text,'DMO_RAW_QUERY_MARKER')>0;
EXIT
SQL
[[ $(tr -d '[:space:]' < "$work/marker.txt") =~ ^[1-9][0-9]*$ ]]
admin <<'SQL' > "$work/audit.jsonl"
WHENEVER SQLERROR EXIT SQL.SQLCODE
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 VERIFY OFF ECHO OFF LINESIZE 32767 TRIMSPOOL ON TRIMOUT ON
ALTER SESSION SET CONTAINER=FREEPDB1;
SELECT JSON_OBJECT('DBID' VALUE dbid, 'INSTANCE_ID' VALUE instance_id,
 'SESSIONID' VALUE sessionid, 'ENTRY_ID' VALUE entry_id, 'STATEMENT_ID' VALUE statement_id,
 'EVENT_TIMESTAMP_UTC' VALUE TO_CHAR(event_timestamp_utc,'YYYY-MM-DD"T"HH24:MI:SS.FF6"Z"'),
 'DBUSERNAME' VALUE dbusername, 'ACTION_NAME' VALUE action_name, 'OBJECT_SCHEMA' VALUE object_schema,
 'OBJECT_NAME' VALUE object_name, 'RETURN_CODE' VALUE return_code, 'CLIENT_PROGRAM_NAME' VALUE client_program_name RETURNING VARCHAR2(4000))
FROM unified_audit_trail WHERE dbusername='DMO_CONNECTOR' AND object_schema='DMO_CONNECTOR'
 AND object_name='SAMPLE' AND action_name IN ('SELECT','INSERT')
ORDER BY event_timestamp_utc, dbid, instance_id, sessionid, entry_id, statement_id;
EXIT
SQL
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python manage.py migrate --noinput
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python -m ci.oracle_probe "$work/audit.jsonl" /tmp/dmo-oracle-evidence.json
