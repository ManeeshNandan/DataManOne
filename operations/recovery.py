"""Signed PostgreSQL backup bundles and guarded recovery drills.

Requires trusted, private libpq configuration and an encrypted backup volume.
No automatic promotion, overwrite, production restore or deletion is performed.
"""
import argparse
import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404 - local operator or fixed validation commands only
import tempfile
import time
from datetime import datetime, timezone
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from engine.strict_json import decode as strict_loads

NAME = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,62}\Z')
LAB = re.compile(r'dmo_restore_[a-z0-9_]{1,48}\Z')
SYSID = re.compile(r'[0-9]{1,20}\Z')
PROBE = """SELECT json_build_object('cluster', system_identifier::text,
'database', current_database(), 'recovery', pg_is_in_recovery(),
'read_only', current_setting('transaction_read_only') = 'on',
'version', current_setting('server_version_num')::integer,
'address', host(inet_server_addr()), 'port', inet_server_port()) FROM pg_control_system()"""


def canonical(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def digest(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def sync_directory(path):
    """Persist directory entries on POSIX; fail rather than claim durable publication."""
    if os.name == 'posix':
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def private_file(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected regular private file')
    if os.name != 'nt' and (path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid()):
        raise ValueError('Private file permissions must exclude group and others')
    return path.resolve(strict=True)


def private_dir(path):
    path = Path(path)
    if path.is_symlink() or not path.is_dir():
        raise ValueError('Expected existing private directory')
    if os.name != 'nt' and (path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid()):
        raise ValueError('Private directory permissions must exclude group and others')
    return path.resolve(strict=True)


def checked_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError('Invalid service name')
    return name


def load_key(path, private=False):
    if private:
        key = load_pem_private_key(private_file(path).read_bytes(), password=None)
        expected = Ed25519PrivateKey
    else:
        key = load_pem_public_key(Path(path).read_bytes())
        expected = Ed25519PublicKey
    if not isinstance(key, expected):
        raise ValueError('Expected Ed25519 key')
    return key


class Libpq:
    def __init__(self, service_file, pass_file, timeout=900):
        if not 10 <= timeout <= 7200:
            raise ValueError('Invalid timeout')
        self.timeout = timeout
        self.service_file = private_file(service_file)
        self.pass_file = private_file(pass_file)
        self.config = configparser.ConfigParser(interpolation=None, strict=True)
        self.config.read_string(self.service_file.read_text(encoding='utf-8'))
        if self.config.defaults():
            raise ValueError('Default service settings not allowed')
        # Do not inherit ambient PGOPTIONS, PGHOST, proxy or application credentials.
        self.env = {k: v for k, v in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','LANG','LC_ALL','TZ'}}
        self.env.update(PGSERVICEFILE=str(self.service_file), PGPASSFILE=str(self.pass_file), PGCONNECT_TIMEOUT='5')

    def dsn(self, service, database=None, endpoint=None):
        checked_name(service)
        if not self.config.has_section(service):
            raise ValueError('Unknown explicit service')
        s = self.config[service]
        allowed = {'host','port','dbname','user','sslmode','sslrootcert','sslcert','sslkey','connect_timeout','target_session_attrs','application_name'}
        if set(s) - allowed or not all(s.get(k) for k in ('host','dbname','user','sslrootcert')) or s.get('sslmode') != 'verify-full':
            raise ValueError('Service must use explicit verified TLS and approved connection options')
        if ',' in s['host'] or '/' in s['host'] or not Path(s['sslrootcert']).is_absolute() or not Path(s['sslrootcert']).is_file():
            raise ValueError('Each recovery service must identify one TLS endpoint and a readable absolute CA file')
        if s.get('sslkey'):
            private_file(s['sslkey'])
        if database is not None and not LAB.fullmatch(database):
            raise ValueError('Invalid lab database name')
        if endpoint is not None:
            validate_probe(endpoint)
        return ('service=' + service + ('' if database is None else ' dbname=' + database)
                + ('' if endpoint is None else ' hostaddr=' + endpoint['address'] + ' port=' + str(endpoint['port'])))

    def run(self, program, args, *, output=False):
        if program not in {'psql','pg_dump','pg_restore','createdb'}:
            raise ValueError('Unsupported utility')
        try:
            result = subprocess.run([program, *args], env=self.env, stdin=subprocess.DEVNULL,  # nosec B603 - reviewed local argv, no shell
                                    stdout=subprocess.PIPE if output else subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=self.timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(program + ' unavailable or timed out') from exc
        if result.returncode:
            raise RuntimeError(program + ' failed; inspect the isolated database using authorised tools')
        return result.stdout if output else None

    def query(self, dsn, sql):
        return self.run('psql', ['-X','-w','-Atq','-v','ON_ERROR_STOP=1','--dbname='+dsn,'-c',sql], output=True)

    def probe(self, service, database=None, endpoint=None):
        result = strict_loads(self.query(self.dsn(service, database, endpoint), PROBE), max_bytes=16384)
        validate_probe(result)
        return result


def validate_probe(row):
    if not isinstance(row, dict) or set(row) != {'cluster','database','recovery','read_only','version','address','port'}:
        raise ValueError('Invalid database identity response')
    if not isinstance(row['cluster'], str) or not SYSID.fullmatch(row['cluster']) or not isinstance(row['database'], str) or not row['database']:
        raise ValueError('Invalid database identity')
    if type(row['recovery']) is not bool or type(row['read_only']) is not bool or type(row['version']) is not int or row['version'] < 100000:
        raise ValueError('Invalid database role/version')
    if not isinstance(row['address'], str) or type(row['port']) is not int or not 1 <= row['port'] <= 65535:
        raise ValueError('Expected TCP endpoint')
    import ipaddress
    if '%' in row['address']:
        raise ValueError('Scoped address unsupported')
    ipaddress.ip_address(row['address'])


def primary(row):
    return not row['recovery'] and not row['read_only']


def topology(rows, expected_cluster):
    if not SYSID.fullmatch(expected_cluster):
        raise ValueError('Expected numeric PostgreSQL cluster identifier')
    if not rows or len(rows) > 8:
        raise ValueError('Expected one to eight endpoints')
    valid = [row for row in rows.values() if row is not None]
    for row in valid:
        validate_probe(row)
    if any(row['cluster'] != expected_cluster for row in valid):
        status = 'foreign_cluster'
    elif len({(row['address'], row['port']) for row in valid}) != len(valid):
        status = 'duplicate_endpoint'
    elif len([row for row in valid if not row['recovery']]) > 1:
        status = 'possible_split_brain'
    elif len(valid) != len(rows):
        status = 'incomplete_visibility'
    elif sum(primary(row) for row in valid) != 1:
        status = 'no_writable_primary'
    else:
        status = 'observed_single_writable_primary'
    return {'status': status, 'nodes': rows, 'promotion_performed': False,
            'fencing_verified': False, 'observed_at': datetime.now(timezone.utc).isoformat()}


def backup(client, service, destination, signing_key, expected_cluster):
    destination = private_dir(destination)
    key = load_key(signing_key, private=True)
    before = client.probe(service)
    if before['cluster'] != expected_cluster or not primary(before):
        raise ValueError('Backup requires a writable primary in this workflow')
    start = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory(prefix='.dmo-backup-', dir=destination) as tmp:
        stage = Path(tmp) / 'bundle'
        stage.mkdir(mode=0o700)
        dump = stage / 'database.dump'
        client.run('pg_dump', ['-w','--format=custom','--file='+str(dump),'--dbname='+client.dsn(service, endpoint=before)])
        os.chmod(dump, 0o600)
        client.run('pg_restore', ['--list', str(dump)])
        after = client.probe(service, endpoint=before)
        if after != before or not primary(after):
            raise ValueError('Source identity or role changed during backup')
        manifest = {'format': 1, 'source': before, 'started': start.isoformat(),
                    'completed': datetime.now(timezone.utc).isoformat(), 'bytes': dump.stat().st_size,
                    'sha256': digest(dump)}
        if not manifest['bytes']:
            raise ValueError('Empty dump')
        raw = canonical(manifest)
        (stage/'manifest.json').write_bytes(raw)
        (stage/'manifest.sig').write_bytes(key.sign(raw))
        for p in stage.iterdir():
            os.chmod(p,0o600)
            with p.open('rb') as f:
                os.fsync(f.fileno())
        import uuid
        final = destination / ('dmo-backup-' + start.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex)
        sync_directory(stage)
        stage.rename(final)
        sync_directory(destination)
    return final


def verify_bundle(bundle, public_key):
    bundle = private_dir(bundle)
    if {p.name for p in bundle.iterdir()} != {'database.dump','manifest.json','manifest.sig'}:
        raise ValueError('Unexpected backup bundle contents')
    manifest_path = private_file(bundle/'manifest.json')
    sig = private_file(bundle/'manifest.sig')
    dump = private_file(bundle/'database.dump')
    if manifest_path.stat().st_size > 16384 or sig.stat().st_size != 64:
        raise ValueError('Invalid manifest/signature size')
    raw = manifest_path.read_bytes()
    load_key(public_key).verify(sig.read_bytes(), raw)
    m = strict_loads(raw, max_bytes=16384)
    if not isinstance(m, dict) or set(m) != {'format','source','started','completed','bytes','sha256'} or type(m['format']) is not int or m['format'] != 1 or raw != canonical(m):
        raise ValueError('Invalid backup manifest')
    validate_probe(m['source'])
    if not primary(m['source']) or type(m['bytes']) is not int or m['bytes'] <= 0 or m['bytes'] != dump.stat().st_size or m['sha256'] != digest(dump):
        raise ValueError('Backup content mismatch')
    start, end = (datetime.fromisoformat(m[x]) for x in ('started','completed'))
    if start.tzinfo is None or end.tzinfo is None or end < start:
        raise ValueError('Invalid backup timestamps')
    return m


RESTORE_RELATIONS = """SELECT json_build_object(
'organisations', (SELECT count(*) FROM public.dam_organisation),
'assets', (SELECT count(*) FROM public.dam_asset),
'collectors', (SELECT count(*) FROM public.dam_agent),
'event_collector_mismatches', (SELECT count(*) FROM public.dam_event e
    LEFT JOIN public.dam_agent a ON a.id=e.agent_id
    LEFT JOIN public.dam_asset s ON s.id=e.asset_id
    WHERE a.id IS NULL OR s.id IS NULL OR a.asset_id IS DISTINCT FROM e.asset_id),
'alert_asset_mismatches', (SELECT count(*) FROM public.dam_alert a
    LEFT JOIN public.dam_event e ON e.id=a.event_id
    WHERE a.event_id IS NOT NULL AND (e.id IS NULL OR e.asset_id IS DISTINCT FROM a.asset_id)),
'asset_organisation_mismatches', (SELECT count(*) FROM public.dam_asset a
    LEFT JOIN public.dam_organisation o ON o.id=a.organisation_id WHERE o.id IS NULL),
'collector_asset_mismatches', (SELECT count(*) FROM public.dam_agent a
    LEFT JOIN public.dam_asset s ON s.id=a.asset_id WHERE s.id IS NULL))"""
RELATION_COUNTS = {'organisations', 'assets', 'collectors'}
RELATION_FAILURES = {'event_collector_mismatches', 'alert_asset_mismatches',
                     'asset_organisation_mismatches', 'collector_asset_mismatches'}


def validate_restored_relations(row):
    if (not isinstance(row, dict) or set(row) != RELATION_COUNTS | RELATION_FAILURES
            or any(type(v) is not int or v < 0 for v in row.values())
            or any(row[k] != 0 for k in RELATION_FAILURES)):
        raise ValueError('Restored application relationship integrity failed')
    return row


def require_lab_identity(current, target, lab_name):
    validate_probe(current)
    if current != {**target, 'database': lab_name} or not primary(current):
        raise ValueError('Lab database identity or role changed')


def restore_drill(client, service, bundle, public_key, lab_name, expected_lab_cluster, scratch):
    if not LAB.fullmatch(lab_name) or not SYSID.fullmatch(expected_lab_cluster):
        raise ValueError('Explicit lab name and cluster ID required')
    # Copy first to private staging to avoid a path replacement between verification and restore.
    bundle = private_dir(bundle)
    if {p.name for p in bundle.iterdir()} != {'database.dump','manifest.json','manifest.sig'}:
        raise ValueError('Unexpected backup bundle contents')
    with tempfile.TemporaryDirectory(prefix='dmo-restore-', dir=private_dir(scratch)) as tmp:
        stage = Path(tmp)
        for name in ('database.dump','manifest.json','manifest.sig'):
            shutil.copyfile(private_file(bundle/name), stage/name)
            os.chmod(stage/name, 0o600)
        m = verify_bundle(stage, public_key)
        target = client.probe(service)
        if target['cluster'] != expected_lab_cluster or target['cluster'] == m['source']['cluster'] or not primary(target):
            raise ValueError('Restore requires an explicitly identified separate writable lab cluster')
        if target['version']//10000 < m['source']['version']//10000:
            raise ValueError('Lab server major version is older than backup source')
        started = time.monotonic()
        client.run('pg_restore', ['--list', str(stage/'database.dump')])
        client.run('createdb', ['-w','--template=template0','--maintenance-db='+client.dsn(service, endpoint=target), lab_name])
        current = client.probe(service, lab_name, endpoint=target)
        require_lab_identity(current, target, lab_name)
        dsn = client.dsn(service, lab_name, endpoint=target)
        client.run('pg_restore', ['-w','--exit-on-error','--single-transaction','--no-owner','--no-privileges','--dbname='+dsn,str(stage/'database.dump')])
        current = client.probe(service, lab_name, endpoint=target)
        require_lab_identity(current, target, lab_name)
        counts = strict_loads(client.query(dsn, "SELECT json_build_object('migrations', (SELECT count(*) FROM public.django_migrations), 'events', (SELECT count(*) FROM public.dam_event))"))
        if not isinstance(counts, dict) or set(counts) != {'migrations','events'} or any(type(v) is not int or v < 0 for v in counts.values()) or counts['migrations'] == 0:
            raise ValueError('Invalid restored application evidence')
        relations = validate_restored_relations(strict_loads(client.query(dsn, RESTORE_RELATIONS), max_bytes=16384))
        require_lab_identity(client.probe(service, lab_name, endpoint=target), target, lab_name)
        return {'status':'lab_restore_completed','backup_sha256':m['sha256'],'target':current,'counts':counts,
                'restored_relations':relations, 'restored_relationship_integrity':True,
                'elapsed_seconds':round(time.monotonic()-started,3), 'application_validated':False,
                'production_approved':False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--service-file'); p.add_argument('--pass-file'); p.add_argument('--timeout',type=int,default=900)
    sub = p.add_subparsers(dest='command',required=True)
    b = sub.add_parser('backup'); b.add_argument('--service',required=True); b.add_argument('--out',required=True); b.add_argument('--key',required=True); b.add_argument('--cluster',required=True)
    v = sub.add_parser('verify'); v.add_argument('--bundle',required=True); v.add_argument('--public-key',required=True)
    h = sub.add_parser('topology'); h.add_argument('--services',nargs='+',required=True); h.add_argument('--cluster',required=True)
    r = sub.add_parser('restore-lab'); r.add_argument('--service',required=True); r.add_argument('--bundle',required=True); r.add_argument('--public-key',required=True); r.add_argument('--database',required=True); r.add_argument('--lab-cluster',required=True); r.add_argument('--evidence',required=True); r.add_argument('--scratch',required=True)
    a = p.parse_args()
    try:
        if a.command == 'verify':
            verify_bundle(a.bundle,a.public_key); print('Backup signature and content verified'); return 0
        if not a.service_file or not a.pass_file: p.error('Explicit private service and password files required')
        client = Libpq(a.service_file,a.pass_file,a.timeout)
        if a.command == 'backup': print(backup(client,a.service,a.out,a.key,a.cluster)); return 0
        if a.command == 'topology':
            if len(set(a.services)) != len(a.services) or len(a.services) > 8: raise ValueError('Invalid service list')
            rows = {}
            for name in a.services:
                checked_name(name)
                try: rows[name] = client.probe(name)
                except (ValueError,RuntimeError): rows[name] = None
            result = topology(rows,a.cluster); print(json.dumps(result,indent=2)); return int(result['status'] != 'observed_single_writable_primary')
        # Reserve evidence path before starting, never overwrite an existing report.
        fd = os.open(a.evidence, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
        with os.fdopen(fd,'w') as stream:
            try:
                result = restore_drill(client,a.service,a.bundle,a.public_key,a.database,a.lab_cluster,a.scratch)
            except Exception as exc:
                json.dump({'status':'failed','error_type':type(exc).__name__,'production_approved':False},stream,indent=2)
                raise
            json.dump(result,stream,indent=2)
        print('Lab restore completed; application validation still required'); return 0
    except Exception as exc:
        # No raw database errors, keys, or credentials in output.
        print('Recovery operation failed: ' + type(exc).__name__,file=__import__('sys').stderr)
        return 1

if __name__ == '__main__':
    raise SystemExit(main())
