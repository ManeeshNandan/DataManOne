# Sourced only at the end of the disposable native lab. Never use on a real cluster.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${phase:-} == ha-rehearsal ]] || { echo 'Disposable HA lab required' >&2; return 1; }
# Physical replication uses a local Unix socket with peer authentication in this single-host lab.
printf 'local replication postgres peer\n' | sudo tee -a /etc/postgresql/16/dmo_source/pg_hba.conf >/dev/null
sudo pg_ctlcluster 16 dmo_source reload
sudo pg_createcluster 16 dmo_standby --port 55433
sudo mv /var/lib/postgresql/16/dmo_standby /var/lib/postgresql/16/dmo_standby_initial
sudo install -d -m 0700 -o postgres -g postgres /var/lib/postgresql/16/dmo_standby
sudo -u postgres /usr/lib/postgresql/16/bin/pg_basebackup -h /var/run/postgresql -p 55431 -U postgres -D /var/lib/postgresql/16/dmo_standby -R -X stream --checkpoint=fast
sudo tee -a /etc/postgresql/16/dmo_standby/postgresql.conf >/dev/null <<'CONF'
listen_addresses = '127.0.0.1'
ssl = on
ssl_cert_file = '/etc/ssl/certs/dmo-ci-server.pem'
ssl_key_file = '/etc/postgresql/dmo-ci-db.key'
hot_standby = on
log_timezone = 'UTC'
shared_preload_libraries = 'pgaudit'
CONF
sudo cp /etc/postgresql/16/dmo_source/pg_hba.conf /etc/postgresql/16/dmo_standby/pg_hba.conf
sudo pg_ctlcluster 16 dmo_standby start
ha_sql() { sudo -u postgres psql -XAtq -v ON_ERROR_STOP=1 -p "$1" -d "$2" -c "$3"; }
[[ $(ha_sql 55433 postgres 'SELECT system_identifier FROM pg_control_system()') == "$source_id" ]]
[[ $(ha_sql 55433 postgres 'SELECT pg_is_in_recovery()') == t ]]
# Configure the application using the existing supported multi-host libpq profile.
sudo systemctl stop datamanone.service
printf 'DMO_DB_HOST="localhost,127.0.0.1"\nDMO_DB_PORT="55431,55433"\n' | sudo tee -a /etc/datamanone/server.env >/dev/null
start_service datamanone.service
ready_version /opt/datamanone
ha_probe() {
    sudo systemd-run --quiet --wait --pipe --collect -p User=datamanone -p WorkingDirectory=/opt/datamanone -p EnvironmentFile=/etc/datamanone/server.env /opt/datamanone/.venv/bin/python /opt/datamanone/ci/ha_probe.py "$1" "$2"
}
ha_probe 55431 "$source_count"
# Freeze application writes, wait for replay through the primary flush LSN, then stop the old primary.
sudo systemctl stop datamanone.service
lsn=$(ha_sql 55431 postgres 'SELECT pg_current_wal_flush_lsn()')
[[ $lsn =~ ^[0-9A-F]+/[0-9A-F]+$ ]]
for attempt in $(seq 1 60); do
    if [[ $(ha_sql 55433 postgres "SELECT COALESCE(pg_last_wal_replay_lsn() >= '$lsn'::pg_lsn, false)") == t ]]; then break; fi
    sleep 1
done
[[ $(ha_sql 55433 postgres "SELECT COALESCE(pg_last_wal_replay_lsn() >= '$lsn'::pg_lsn, false)") == t ]]
[[ $(event_digest 55431 datamanone) == "$(event_digest 55433 datamanone)" ]]
expected_digest=$(event_digest 55431 datamanone)
sudo pg_ctlcluster 16 dmo_source stop
if sudo pg_ctlcluster 16 dmo_source status || pg_isready -h 127.0.0.1 -p 55431 -q; then
    echo 'Old primary is still running or accepting connections' >&2; return 1
fi
sudo pg_ctlcluster 16 dmo_standby promote
for attempt in $(seq 1 30); do
    if [[ $(ha_sql 55433 postgres 'SELECT pg_is_in_recovery()') == f ]]; then break; fi
    sleep 1
done
[[ $(ha_sql 55433 postgres 'SELECT pg_is_in_recovery()') == f ]]
start_service datamanone.service
ready_version /opt/datamanone
ha_probe 55433 "$source_count"
[[ $(event_digest 55433 datamanone) == "$expected_digest" ]]
# A real collector heartbeat proves the promoted endpoint accepts application writes.
DMO_AGENT_TOKEN="$token" python - <<'PY'
import os
from agent.collector import Client
assert Client('https://127.0.0.1', os.environ['DMO_AGENT_TOKEN'], ca='/etc/ssl/certs/dmo-ci-root.pem').send('heartbeat', {}) == {'ok': True}
PY
ha_probe 55433 "$source_count"
if sudo pg_ctlcluster 16 dmo_source status || pg_isready -h 127.0.0.1 -p 55431 -q; then return 1; fi
printf '%s\n' '{"status":"passed","physical_replication":true,"old_primary_stopped":true,"promoted_standby":true,"application_tls_reconnect":true,"event_digest_match":true,"heartbeat_write":true,"external_fencing_verified":false,"production_approved":false}' > "$work/ha.json"
echo 'Controlled single-host PostgreSQL promotion and application reconnection verified'
