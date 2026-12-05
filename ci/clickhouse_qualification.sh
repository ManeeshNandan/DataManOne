#!/usr/bin/env bash
# Disposable CI container; no production credentials or source logs.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DMO_CLICKHOUSE_CONTAINER:-} =~ ^[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d /tmp/dmo-clickhouse.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
ch() { docker exec -i "$DMO_CLICKHOUSE_CONTAINER" clickhouse-client "$@"; }
ch --query 'CREATE DATABASE dmo_connector'
ch --query 'CREATE TABLE dmo_connector.sample (id UInt64) ENGINE=MergeTree ORDER BY id'
ch --query_id dmo_ci_insert --query 'INSERT INTO dmo_connector.sample VALUES (1),(2)'
ch --query_id dmo_ci_read --query "SELECT 'DMO_RAW_QUERY_MARKER', id FROM dmo_connector.sample ORDER BY id"
if ch --query_id dmo_ci_failure --query 'SELECT throwIf(1)'; then echo 'Expected synthetic query failure' >&2; exit 1; fi
ch --query 'SYSTEM FLUSH LOGS'
[[ $(ch --query "SELECT count() FROM system.query_log WHERE query_id='dmo_ci_read' AND type='QueryFinish' AND position(query,'DMO_RAW_QUERY_MARKER')>0") == 1 ]]
ch --query "SELECT hostName() AS hostname, query_id, concat(formatDateTime(event_time_microseconds,'%Y-%m-%dT%H:%i:%S','UTC'),'.',leftPad(toString(toUnixTimestamp64Micro(event_time_microseconds)%1000000),6,'0'),'Z') AS event_time, toString(type) AS type,user,current_database,query_kind,toString(address) AS address,result_rows FROM system.query_log WHERE query_id IN ('dmo_ci_insert','dmo_ci_read','dmo_ci_failure') AND type IN ('QueryFinish','ExceptionBeforeStart','ExceptionWhileProcessing') ORDER BY event_time_microseconds,query_id FORMAT JSONEachRow" > "$work/audit.jsonl"
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python manage.py migrate --noinput
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python -m ci.clickhouse_probe "$work/audit.jsonl" /tmp/dmo-clickhouse-evidence.json
