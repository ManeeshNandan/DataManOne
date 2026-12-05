#!/usr/bin/env bash
# Disposable MariaDB service container only, no production credentials or logs.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DMO_MARIADB_CONTAINER:-} =~ ^[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d /tmp/dmo-mariadb.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
umask 077
sql() { docker exec -i "$DMO_MARIADB_CONTAINER" sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb -uroot --batch --skip-column-names'; }
[[ $(printf '%s\n' 'SELECT @@system_time_zone;' | sql) == UTC ]]
sql <<'SQL'
CREATE DATABASE dmo_connector;
CREATE TABLE dmo_connector.sample (id INT PRIMARY KEY);
INSERT INTO dmo_connector.sample VALUES (1);
INSTALL SONAME 'server_audit';
SET GLOBAL server_audit_output_type='FILE';
SET GLOBAL server_audit_file_path='/var/lib/mysql/dmo-ci-audit.log';
SET GLOBAL server_audit_events='CONNECT,QUERY,TABLE';
SET GLOBAL server_audit_logging=ON;
SQL
sql <<'SQL'
SELECT 'DMO_RAW_QUERY_MARKER', id FROM dmo_connector.sample;
UPDATE dmo_connector.sample SET id=2 WHERE id=1;
SQL
sql <<'SQL'
SET GLOBAL server_audit_logging=OFF;
SQL
docker exec "$DMO_MARIADB_CONTAINER" cat /var/lib/mysql/dmo-ci-audit.log > "$work/audit.txt"
# Metadata is verified in a fresh, isolated Django test-client environment.
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python manage.py migrate --noinput
DMO_DEBUG=1 DMO_VALIDATION_DIR="$work" DJANGO_SETTINGS_MODULE=config.release_test_settings python -m ci.mariadb_probe "$work/audit.txt" /tmp/dmo-mariadb-evidence.json
