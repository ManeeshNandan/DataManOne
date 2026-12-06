#!/usr/bin/env bash
# This script intentionally provisions fresh services on disposable hosted CI runners only.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || { echo 'Disposable GitHub-hosted runner required'; exit 2; }
cd "$(dirname "$0")/.."
work=$(mktemp -d /tmp/dmo-ci.XXXXXXXX)
chmod 700 "$work"
phase=provision
finish() {
    rc=$?
    if (( rc != 0 )); then
        printf '{"status":"failed","phase":"%s","exit_code":%d,"production_approved":false}\n' "$phase" "$rc" > /tmp/dmo-native-evidence.json
        echo "Native qualification failed at: $phase (exit $rc)" >&2
    fi
    rm -rf -- "$work"
    return "$rc"
}
trap finish EXIT
start_service() {
    if ! sudo systemctl start "$1"; then
        # Disposable synthetic CI only. Never publish production service journals.
        sudo systemctl show "$1" -p Result -p ExecMainCode -p ExecMainStatus --no-pager || true
        sudo journalctl -u "$1" --no-pager -n 80 -o cat || true
        return 1
    fi
}
sudo apt-get update -qq
sudo apt-get install -y postgresql-16 postgresql-client-16 postgresql-16-pgaudit nginx python3-venv openssl
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=DMO disposable lab CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$work/ca.key" -out "$work/ca.crt" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' -keyout "$work/tls.key" -out "$work/tls.csr" >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=IP:127.0.0.1,DNS:localhost' > "$work/tls.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/tls.ext" -out "$work/tls.crt" >/dev/null 2>&1
openssl verify -CAfile "$work/ca.crt" -verify_ip 127.0.0.1 "$work/tls.crt"
sudo install -m 0644 "$work/ca.crt" /etc/ssl/certs/dmo-ci-root.pem
sudo install -m 0644 "$work/tls.crt" /etc/ssl/certs/dmo-ci-server.pem
sudo install -m 0600 "$work/tls.key" /etc/ssl/private/dmo-ci-web.key
sudo install -o postgres -g postgres -m 0600 "$work/tls.key" /etc/postgresql/dmo-ci-db.key
ca=/etc/ssl/certs/dmo-ci-root.pem
pw=$(openssl rand -hex 24)
app_pw=$(openssl rand -hex 24)
printf '::add-mask::%s\n::add-mask::%s\n' "$pw" "$app_pw"
sudo install -d -m 0700 -o postgres -g postgres /var/lib/postgresql/16/dmo_pitr_archive
for name in dmo_source dmo_lab; do
    port=55431; [[ $name == dmo_source ]] || port=55432
    sudo pg_createcluster 16 "$name" --port "$port"
    sudo tee -a "/etc/postgresql/16/$name/postgresql.conf" >/dev/null <<EOF
listen_addresses = '127.0.0.1'
ssl = on
ssl_cert_file = '/etc/ssl/certs/dmo-ci-server.pem'
ssl_key_file = '/etc/postgresql/dmo-ci-db.key'
logging_collector = on
log_destination = 'jsonlog'
log_directory = 'log'
log_timezone = 'UTC'
log_connections = on
log_disconnections = on
shared_preload_libraries = 'pgaudit'
EOF
    if [[ $name == dmo_source ]]; then
        sudo tee -a "/etc/postgresql/16/$name/postgresql.conf" >/dev/null <<'PITR'
archive_mode = on
archive_command = 'if test -f /var/lib/postgresql/16/dmo_pitr_archive/%f; then cmp %p /var/lib/postgresql/16/dmo_pitr_archive/%f; else cp %p /var/lib/postgresql/16/dmo_pitr_archive/%f.tmp && mv /var/lib/postgresql/16/dmo_pitr_archive/%f.tmp /var/lib/postgresql/16/dmo_pitr_archive/%f; fi'
PITR
    fi
    sudo tee "/etc/postgresql/16/$name/pg_hba.conf" >/dev/null <<'EOF'
local all postgres peer
hostssl all all 127.0.0.1/32 scram-sha-256
EOF
    sudo pg_ctlcluster 16 "$name" start
    sudo -u postgres psql -X -p "$port" -d postgres -v ON_ERROR_STOP=1 -v pw="$pw" <<'SQL'
ALTER ROLE postgres PASSWORD :'pw';
SQL
done
sudo -u postgres psql -X -p 55431 -d postgres -v ON_ERROR_STOP=1 -v pw="$app_pw" <<'SQL'
CREATE ROLE dmo_app LOGIN PASSWORD :'pw';
CREATE DATABASE datamanone OWNER dmo_app;
CREATE DATABASE dmo_monitor;
SQL
# Independent password-authenticated TLS probe before invoking Django or systemd.
phase=postgres-tls
(umask 077; printf '127.0.0.1:55431:datamanone:dmo_app:%s\n' "$app_pw" > "$work/app.pgpass")
actual=$(PGPASSFILE="$work/app.pgpass" psql -X -w -Atq -v ON_ERROR_STOP=1 "host=127.0.0.1 port=55431 dbname=datamanone user=dmo_app sslmode=verify-full sslrootcert=$ca gssencmode=disable" -c "SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
[[ $actual == t ]]
echo 'Independent PostgreSQL TLS connection passed'
# Build the actual offline wheelhouse and stage the actual production installer.
phase=wheelhouse
PIP_CONSTRAINT="$PWD/locks/native-ubuntu24-py312.txt" bash deploy/build-wheelhouse.sh "$work/wheels"
DMO_CI_CONFIG="$work/server.env" DMO_CI_PASSWORD="$app_pw" python - <<'PY'
import os
from operations.setup_config import configuration
fd = os.open(os.environ['DMO_CI_CONFIG'], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
    f.write(configuration('127.0.0.1', '127.0.0.1', 55431, 'datamanone', 'dmo_app', os.environ['DMO_CI_PASSWORD'], '/etc/ssl/certs/dmo-ci-root.pem', native_proxy=True))
    f.write('DMO_CI_LAB="1"\n')
PY
# Register only generated secret values for GitHub masking; never dump the environment.
python - "$work/server.env" <<'PYMASK'
import sys
from pathlib import Path
for line in Path(sys.argv[1]).read_text().splitlines():
    if line.startswith(('DMO_SECRET_KEY=', 'DMO_DB_PASSWORD=', 'DMO_MFA_KEY=', 'DMO_METRICS_TOKEN=')):
        print('::add-mask::' + line.split('=', 1)[1].strip('"'))
PYMASK
phase=stage
sudo bash deploy/stage-native.sh 127.0.0.1 /etc/ssl/certs/dmo-ci-server.pem /etc/ssl/private/dmo-ci-web.key "$work/server.env" "$work/wheels"
phase=locked-dependencies
/opt/datamanone/.venv/bin/python -m operations.locked_profile locks/native-ubuntu24-py312.txt > "$work/lock.json"
phase=database-role-boundary
# Negative probes use only the disposable lab role, before any application migrations.
runtime_role_check() {
    sudo systemd-run --quiet --wait --pipe --collect -p User=datamanone -p WorkingDirectory=/opt/datamanone -p EnvironmentFile=/etc/datamanone/server.env /opt/datamanone/.venv/bin/python -m operations.native_install check-runtime --host 127.0.0.1
}
require_privilege_denial() {
    if runtime_role_check > "$work/role-check.log" 2>&1; then
        echo 'Overprivileged application role passed unexpectedly' >&2; return 1
    fi
    grep -Fq 'Application database role has prohibited cluster-wide privileges or memberships' "$work/role-check.log"
}
runtime_role_check
sudo -u postgres psql -X -p 55431 -d postgres -v ON_ERROR_STOP=1 -c 'ALTER ROLE dmo_app CREATEDB'
require_privilege_denial
sudo -u postgres psql -X -p 55431 -d postgres -v ON_ERROR_STOP=1 <<'SQL'
ALTER ROLE dmo_app NOCREATEDB;
CREATE ROLE dmo_ci_role_bridge NOLOGIN;
GRANT pg_read_all_data TO dmo_ci_role_bridge;
GRANT dmo_ci_role_bridge TO dmo_app;
SQL
require_privilege_denial
sudo -u postgres psql -X -p 55431 -d postgres -v ON_ERROR_STOP=1 <<'SQL'
REVOKE dmo_ci_role_bridge FROM dmo_app;
REVOKE pg_read_all_data FROM dmo_ci_role_bridge;
DROP ROLE dmo_ci_role_bridge;
SQL
runtime_role_check
phase=prepare
start_service datamanone-prepare.service
phase=web
start_service datamanone.service
sudo nginx -t
sudo systemctl restart nginx
for attempt in $(seq 1 30); do
    if curl --silent --fail --cacert "$ca" https://127.0.0.1/health/ready/ >/dev/null; then break; fi
    sleep 2
done
phase=https
python -m operations.monitoring --url https://127.0.0.1/health/ready/ --ca "$ca"
test "$(curl --silent --cacert "$ca" -o /dev/null -w '%{http_code}' https://127.0.0.1/health/metrics/)" = 403
curl --silent --fail --cacert "$ca" https://127.0.0.1/static/app.css >/dev/null
# Read the generated token without displaying it; native service configuration remains root-private.
metrics=$(sed -n 's/^DMO_METRICS_TOKEN="\(.*\)"$/\1/p' "$work/server.env")
curl --silent --fail --cacert "$ca" -H "Authorization: Bearer $metrics" https://127.0.0.1/health/metrics/ | grep -q '^dmo_collectors_active '
probe() {
    sudo systemd-run --quiet --wait --pipe --collect -p User=datamanone -p WorkingDirectory=/opt/datamanone -p EnvironmentFile=/etc/datamanone/server.env /opt/datamanone/.venv/bin/python /opt/datamanone/ci/native_probe.py "$1"
}
phase=native-audit
token=$(probe seed)
printf '::add-mask::%s\n' "$token"
phase=https-security
DMO_AGENT_TOKEN="$token" python -m ci.security_probe "$work/security.json"
phase=authenticated-portal
# Synthetic credentials are passed through a private file, never printed or uploaded.
(umask 077; sudo systemd-run --quiet --wait --pipe --collect -p User=datamanone -p WorkingDirectory=/opt/datamanone -p EnvironmentFile=/etc/datamanone/server.env /opt/datamanone/.venv/bin/python -m ci.portal_probe seed > "$work/portal-actors.json")
python -m ci.portal_probe run "$work/portal-actors.json" "$work/portal.json"
rm -f "$work/portal-actors.json"
phase=native-audit
# Generate an actual pgAudit event on the isolated database, not a synthetic JSON fixture.
sudo -u postgres psql -X -p 55431 -d dmo_monitor -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pgaudit;
CREATE TABLE public.dmo_ci_probe (id integer);
INSERT INTO public.dmo_ci_probe VALUES (1);
SET pgaudit.log_relation = on;
SET pgaudit.log = 'read';
SELECT id FROM public.dmo_ci_probe;
SQL
for attempt in $(seq 1 15); do
    sudo find /var/lib/postgresql/16/dmo_source/log -name '*.json' -type f -exec cat {} + > "$work/audit.jsonl"
    if grep -q 'AUDIT:.*SELECT.*public.dmo_ci_probe' "$work/audit.jsonl"; then break; fi
    sleep 1
done
grep -q 'AUDIT:.*SELECT.*public.dmo_ci_probe' "$work/audit.jsonl"
for spool in first replay; do
    DMO_AGENT_TOKEN="$token" python -m agent.collector --server https://127.0.0.1 --ca "$ca" --logs "$work/audit.jsonl" --format pg-json --spool "$work/$spool.sqlite3" --once
done
probe verify
phase=gateway-boundary
bash ci/gateway_qualification.sh "$work" "$ca"
phase=concurrent-ingestion
# Bounded concurrency smoke test, not a production capacity claim.
DMO_AGENT_TOKEN="$token" python - "$work/load.json" <<'PYLOAD'
import json, os, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from agent.collector import Client
from agent.ack import validate_ack
stamp = datetime.now(timezone.utc).isoformat()
batches = [[{'source_id':str(uuid.uuid4()), 'occurred_at':stamp, 'database':'dmo_ci_load', 'operation':'SELECT', 'object_name':'public.synthetic_load'} for _ in range(100)] for _ in range(4)]
def send(batch):
    client = Client('https://127.0.0.1', os.environ['DMO_AGENT_TOKEN'], ca='/etc/ssl/certs/dmo-ci-root.pem')
    return validate_ack(client.send('events', batch), len(batch))
start = time.monotonic()
with ThreadPoolExecutor(max_workers=4) as pool:
    if list(pool.map(send, batches)) != [(100, 0)] * 4:
        raise RuntimeError('Concurrent delivery failed')
    elapsed = time.monotonic() - start
    if list(pool.map(send, batches)) != [(0, 100)] * 4:
        raise RuntimeError('Concurrent replay failed')
Path(sys.argv[1]).write_text(json.dumps({'unique_events':400, 'concurrent_clients':4, 'elapsed_seconds':elapsed}))
PYLOAD
probe verify-load
phase=collector-outage
python -m ci.reliability_probe seed "$work/outage.jsonl"
sudo systemctl stop datamanone.service
[[ $(curl --silent --cacert "$ca" -o /dev/null -w '%{http_code}' https://127.0.0.1/health/ready/) == 502 ]]
collect_outage() {
    DMO_AGENT_TOKEN="$token" python -m agent.collector --server https://127.0.0.1 --ca "$ca" --logs "$work/outage.jsonl" --format normalized --spool "$work/outage.sqlite3" --once
}
if collect_outage; then echo 'Collector unexpectedly succeeded during outage' >&2; exit 1; fi
python -m ci.reliability_probe pending "$work/outage.sqlite3" 250
start_service datamanone.service
for attempt in $(seq 1 30); do
    if curl --silent --fail --cacert "$ca" https://127.0.0.1/health/ready/ >/dev/null; then break; fi
    sleep 2
done
python -m operations.monitoring --url https://127.0.0.1/health/ready/ --ca "$ca"
collect_outage
python -m ci.reliability_probe pending "$work/outage.sqlite3" 0
phase=paced-load
# Fixed read-only aggregate query; no patient data or SQL audit contents exported.
capacity_snapshot() {
    sudo -u postgres psql -XAtq -v ON_ERROR_STOP=1 -p 55431 -d datamanone -c "SELECT json_build_object('events', (SELECT count(*) FROM public.dam_event), 'event_bytes', pg_total_relation_size('public.dam_event'), 'database_bytes', pg_database_size(current_database()), 'wal_position', pg_wal_lsn_diff(pg_current_wal_insert_lsn(), '0/0')::bigint)"
}
capacity_snapshot > "$work/capacity-before.json"
DMO_AGENT_TOKEN="$token" python -m ci.reliability_probe sustained "$work/reliability.json"
probe verify-reliability
capacity_snapshot > "$work/capacity-after.json"
python -m operations.capacity --before "$work/capacity-before.json" --after "$work/capacity-after.json" --out "$work/capacity.json" --events 12000
phase=multi-asset-burst
(umask 077; probe seed-burst > "$work/burst-tokens.json")
capacity_snapshot > "$work/burst-before.json"
python -m ci.burst_probe "$work/burst-tokens.json" "$work/burst.json"
rm -f "$work/burst-tokens.json"
probe verify-burst
capacity_snapshot > "$work/burst-after.json"
python -m operations.capacity --before "$work/burst-before.json" --after "$work/burst-after.json" --out "$work/burst-capacity.json" --events 4000
phase=code-switch
# Pinned previously published source; only disposable hosted CI may perform this switch.
previous=/opt/dmo-ci-previous
sudo mkdir -m 0755 "$previous"
git archive 3f160b0ec66d842f368911f9f7d7c4e197a478f5 | sudo tar -xf - -C "$previous"
if ! python -m operations.upgrade_plan --previous "$previous" --candidate . > "$work/upgrade.json"; then
    cat "$work/upgrade.json"
    exit 1
fi
cat "$work/upgrade.json"
event_digest() {
    sudo -u postgres psql -X -p "$1" -d "$2" -v ON_ERROR_STOP=1 -q -c 'COPY (SELECT row_to_json(t)::text FROM public.dam_event t ORDER BY id) TO STDOUT' | sha256sum | cut -d' ' -f1
}
before=$(event_digest 55431 datamanone)
config_before=$(sudo sha256sum /etc/datamanone/server.env)
ready_version() {
    for attempt in $(seq 1 30); do
        if curl --silent --fail --cacert "$ca" https://127.0.0.1/health/ready/ >/dev/null; then break; fi
        sleep 2
    done
    python -m operations.monitoring --url https://127.0.0.1/health/ready/ --ca "$ca"
    pid=$(systemctl show -p MainPID --value datamanone.service)
    [[ $(sudo readlink "/proc/$pid/cwd") == "$1" ]]
}
sudo systemctl stop datamanone.service
sudo mkdir -m 0755 /etc/systemd/system/datamanone.service.d
printf '[Service]\nWorkingDirectory=%s\n' "$previous" | sudo tee /etc/systemd/system/datamanone.service.d/ci-rollback.conf >/dev/null
sudo systemctl daemon-reload
start_service datamanone.service
ready_version "$previous"
# Same environment must pass the actual readiness probe in both versions.
sudo systemctl stop datamanone.service
sudo rm /etc/systemd/system/datamanone.service.d/ci-rollback.conf
sudo systemctl daemon-reload
start_service datamanone.service
ready_version /opt/datamanone
[[ $(event_digest 55431 datamanone) == "$before" ]]
[[ $(sudo sha256sum /etc/datamanone/server.env) == "$config_before" ]]
probe verify-reliability
probe verify-burst
echo 'Same-schema rollback and re-upgrade preserved event rows and configuration'
phase=recovery
# Guarded signed backup + restore into a separate TLS cluster, using only synthetic data.
mkdir -m 700 "$work/backups" "$work/scratch"
openssl genpkey -algorithm ED25519 -out "$work/signing.key"
chmod 600 "$work/signing.key"
openssl pkey -in "$work/signing.key" -pubout -out "$work/verify.pem"
(umask 077; cat > "$work/service.conf" <<EOF
[source]
host=127.0.0.1
port=55431
dbname=datamanone
user=postgres
sslmode=verify-full
sslrootcert=$ca
[lab]
host=127.0.0.1
port=55432
dbname=postgres
user=postgres
sslmode=verify-full
sslrootcert=$ca
EOF
printf '127.0.0.1:55431:*:postgres:%s\n127.0.0.1:55432:*:postgres:%s\n' "$pw" "$pw" > "$work/pgpass")
source_id=$(sudo -u postgres psql -XAtq -p 55431 -d postgres -c 'SELECT system_identifier FROM pg_control_system()')
lab_id=$(sudo -u postgres psql -XAtq -p 55432 -d postgres -c 'SELECT system_identifier FROM pg_control_system()')
recovery=(python -m operations.recovery --service-file "$work/service.conf" --pass-file "$work/pgpass")
"${recovery[@]}" topology --services source --cluster "$source_id"
bundle=$("${recovery[@]}" backup --service source --cluster "$source_id" --out "$work/backups" --key "$work/signing.key")
"${recovery[@]}" restore-lab --service lab --lab-cluster "$lab_id" --database dmo_restore_ci --bundle "$bundle" --public-key "$work/verify.pem" --scratch "$work/scratch" --evidence "$work/recovery.json"
source_count=$(sudo -u postgres psql -XAtq -p 55431 -d datamanone -c 'SELECT count(*) FROM dam_event')
lab_count=$(sudo -u postgres psql -XAtq -p 55432 -d dmo_restore_ci -c 'SELECT count(*) FROM dam_event')
[[ $source_count == "$lab_count" && $source_count -gt 0 ]]
[[ $(event_digest 55431 datamanone) == "$(event_digest 55432 dmo_restore_ci)" ]]
echo 'Restored event rows match source digest' 
phase=pitr-rehearsal
source ci/pitr_qualification.sh
phase=ha-rehearsal
source ci/ha_qualification.sh
phase=evidence
# Export only non-secret results, not native audit logs, dumps or private keys.
python - "$work/recovery.json" "$source_count" "$work/load.json" "$work/reliability.json" "$work/upgrade.json" "$work/lock.json" "$work/security.json" "$work/ha.json" "$work/portal.json" "$work/capacity.json" "$work/pitr.json" "$work/burst.json" "$work/burst-capacity.json" <<'PY'
import json, sys
from pathlib import Path
report = json.loads(Path(sys.argv[1]).read_text())
report.update(native_installer='passed', https='passed', native_pgaudit='passed', restored_event_count=int(sys.argv[2]), bounded_load=json.loads(Path(sys.argv[3]).read_text()))
report['reliability'] = json.loads(Path(sys.argv[4]).read_text())
report['reliability']['outage_buffered_and_recovered'] = 250
report['upgrade'] = json.loads(Path(sys.argv[5]).read_text())
report['upgrade']['rollback_and_reupgrade'] = 'passed'
report['restored_event_digest_match'] = True
report['database_role_boundary'] = {'baseline_passed': True, 'direct_createdb_denied': True, 'transitive_cluster_role_denied': True, 'revocation_recheck_passed': True}
report['locked_dependencies'] = json.loads(Path(sys.argv[6]).read_text())
report['https_security'] = json.loads(Path(sys.argv[7]).read_text())
report['ha_rehearsal'] = json.loads(Path(sys.argv[8]).read_text())
report['authenticated_portal'] = json.loads(Path(sys.argv[9]).read_text())
report['capacity'] = json.loads(Path(sys.argv[10]).read_text())
report['pitr_rehearsal'] = json.loads(Path(sys.argv[11]).read_text())
report['burst_workload'] = json.loads(Path(sys.argv[12]).read_text())
report['burst_capacity'] = json.loads(Path(sys.argv[13]).read_text())
report['burst_asset_integrity'] = True
import os
from operations import release
report.update(version=release.VERSION, git_commit=os.environ['GITHUB_SHA'], manifest_sha256=release.digest(Path(release.MANIFEST)))
Path('/tmp/dmo-native-evidence.json').write_text(json.dumps(report, indent=2)+'\n')
PY
