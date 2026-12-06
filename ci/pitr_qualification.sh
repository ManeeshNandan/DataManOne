# Sourced only by the native lab on a disposable GitHub-hosted runner.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${phase:-} == pitr-rehearsal ]] || { echo 'Disposable PITR lab required' >&2; return 1; }
pitr_sql() { sudo -u postgres psql -XAtq -v ON_ERROR_STOP=1 -p "$1" -d "$2" -c "$3"; }
pitr_archive=/var/lib/postgresql/16/dmo_pitr_archive
pitr_data=/var/lib/postgresql/16/dmo_pitr
[[ $(pitr_sql 55431 postgres 'SHOW archive_mode') == on ]]
[[ $(pitr_sql 55431 postgres 'SELECT system_identifier FROM pg_control_system()') == "$source_id" ]]
# Use a synthetic marker table outside the application database.
pitr_sql 55431 dmo_monitor 'CREATE TABLE public.dmo_pitr_markers (id integer PRIMARY KEY); INSERT INTO public.dmo_pitr_markers VALUES (1)'
printf 'local replication postgres peer\n' | sudo tee -a /etc/postgresql/16/dmo_source/pg_hba.conf >/dev/null
sudo pg_ctlcluster 16 dmo_source reload
sudo pg_createcluster 16 dmo_pitr --port 55434
sudo mv "$pitr_data" "${pitr_data}_initial"
sudo install -d -m 0700 -o postgres -g postgres "$pitr_data"
sudo -u postgres /usr/lib/postgresql/16/bin/pg_basebackup -h /var/run/postgresql -p 55431 -U postgres -D "$pitr_data" -X stream --checkpoint=fast
sudo -u postgres /usr/lib/postgresql/16/bin/pg_verifybackup "$pitr_data"
# A committed change after the base backup must be recovered from archived WAL.
pitr_sql 55431 dmo_monitor 'INSERT INTO public.dmo_pitr_markers VALUES (2)'
target_segment=$(pitr_sql 55431 postgres "SELECT pg_walfile_name(pg_create_restore_point('dmo_ci_before_later_write'))")
pitr_sql 55431 dmo_monitor 'INSERT INTO public.dmo_pitr_markers VALUES (3)'
later_segment=$(pitr_sql 55431 postgres 'SELECT pg_walfile_name(pg_current_wal_insert_lsn())')
[[ $target_segment =~ ^[0-9A-F]{24}$ && $later_segment =~ ^[0-9A-F]{24}$ ]]
pitr_sql 55431 postgres 'SELECT pg_switch_wal()'
for attempt in $(seq 1 90); do
    if sudo -u postgres test -s "$pitr_archive/$target_segment" && sudo -u postgres test -s "$pitr_archive/$later_segment"; then break; fi
    sleep 1
done
sudo -u postgres test -s "$pitr_archive/$target_segment"
sudo -u postgres test -s "$pitr_archive/$later_segment"
[[ $(pitr_sql 55431 dmo_monitor "SELECT string_agg(id::text, ',' ORDER BY id) FROM public.dmo_pitr_markers") == 1,2,3 ]]
expected_pitr_digest=$(event_digest 55431 datamanone)
# Recover using archived WAL only; no streaming connection and no TCP listener.
sudo tee -a /etc/postgresql/16/dmo_pitr/postgresql.conf >/dev/null <<'CONF'
listen_addresses = ''
archive_mode = off
hot_standby = on
shared_preload_libraries = 'pgaudit'
restore_command = 'cp /var/lib/postgresql/16/dmo_pitr_archive/%f %p'
primary_conninfo = ''
recovery_target_name = 'dmo_ci_before_later_write'
recovery_target_timeline = 'current'
recovery_target_action = 'pause'
CONF
sudo tee /etc/postgresql/16/dmo_pitr/pg_hba.conf >/dev/null <<'HBA'
local all postgres peer
HBA
sudo -u postgres touch "$pitr_data/recovery.signal"
sudo pg_ctlcluster 16 dmo_pitr start
for attempt in $(seq 1 60); do
    if [[ $(pitr_sql 55434 postgres 'SELECT pg_get_wal_replay_pause_state()' 2>/dev/null || true) == paused ]]; then break; fi
    sleep 1
done
[[ $(pitr_sql 55434 postgres 'SELECT pg_get_wal_replay_pause_state()') == paused ]]
[[ $(pitr_sql 55434 postgres 'SELECT pg_is_in_recovery()') == t ]]
[[ $(pitr_sql 55434 postgres 'SHOW transaction_read_only') == on ]]
[[ $(pitr_sql 55434 postgres 'SELECT system_identifier FROM pg_control_system()') == "$source_id" ]]
[[ $(pitr_sql 55434 dmo_monitor "SELECT string_agg(id::text, ',' ORDER BY id) FROM public.dmo_pitr_markers") == 1,2 ]]
[[ $(event_digest 55434 datamanone) == "$expected_pitr_digest" ]]
# Never promote this copy. Stop it before the separate HA rehearsal.
sudo pg_ctlcluster 16 dmo_pitr stop
if sudo pg_ctlcluster 16 dmo_pitr status; then return 1; fi
[[ $(pitr_sql 55431 postgres 'SELECT pg_is_in_recovery()') == f ]]
printf '%s\n' '{"status":"passed","base_backup_verified":true,"archived_wal_verified":true,"named_target_paused":true,"source_markers":3,"restored_markers":2,"post_target_write_excluded":true,"event_digest_match":true,"same_cluster_identity":true,"read_only_recovery":true,"recovery_copy_stopped":true,"source_still_primary":true,"production_approved":false}' > "$work/pitr.json"
echo 'Archived WAL point-in-time recovery verified at a named target; no promotion performed'
