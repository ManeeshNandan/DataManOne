#!/usr/bin/env bash
# Disposable service container only; do not enable general logging on production systems here.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DMO_MYSQL_CONTAINER:-} =~ ^[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d /tmp/dmo-mysql.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
sql() { docker exec -i "$DMO_MYSQL_CONTAINER" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot --batch --raw --skip-column-names'; }
sql <<'SQL'
CREATE DATABASE dmo_connector;
CREATE TABLE dmo_connector.sample (id INT PRIMARY KEY);
SET GLOBAL log_output='TABLE';
SET GLOBAL general_log=ON;
SQL
sql <<'SQL'
INSERT INTO dmo_connector.sample VALUES (1);
SELECT 'DMO_RAW_QUERY_MARKER', id FROM dmo_connector.sample;
SQL
if printf '%s\n' 'SELECT DMO_RAW_QUERY_MARKER FROM dmo_connector.nonexistent;' | sql; then echo 'Expected synthetic failure' >&2; exit 1; fi
printf '%s\n' 'SET GLOBAL general_log=OFF;' | sql
[[ $(printf '%s\n' "SELECT count(*) FROM mysql.general_log WHERE command_type='Query' AND LOCATE('DMO_RAW_QUERY_MARKER',argument)>0;" | sql) == 2 ]]
sql < agent/mysql_general_projection.sql > "$work/audit.jsonl"
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python manage.py migrate --noinput
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python -m ci.mysql_probe "$work/audit.jsonl" /tmp/dmo-mysql-evidence.json
