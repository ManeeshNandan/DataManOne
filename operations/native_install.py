"""Generate a fresh native Ubuntu deployment bundle; never start or enable services."""
import argparse
import os
from pathlib import Path
import re
import shutil
import sys
from operations.setup_config import host

ROOT = Path(__file__).resolve().parents[1]
UNITS = ('datamanone.service', 'datamanone-maintenance.service', 'datamanone-maintenance.timer',
         'datamanone-reports.service', 'datamanone-reports.timer')


def tls_path(value):
    # Nginx and systemd syntax are not shell syntax. Reject metacharacters rather than escape them.
    if not isinstance(value, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]{1,254}', value):
        raise ValueError('TLS path must be absolute and contain only safe path characters')
    if any(p in ('.', '..') for p in value.split('/')[1:]) or '//' in value or value.endswith('/'):
        raise ValueError('Non-canonical TLS path')
    return value


def nginx_config(hostname, cert, key):
    hostname = host(hostname)
    cert, key = tls_path(cert), tls_path(key)
    if cert == key: raise ValueError('Use separate certificate and key files')
    template = (ROOT / 'deploy/nginx.conf.example').read_text()
    # Substitute exactly the known tokens, never interpolate unvalidated values.
    replacements = {'security.example.org': hostname, '/etc/ssl/certs/datamanone-fullchain.pem': cert,
                    '/etc/ssl/private/datamanone.key': key}
    return re.sub('|'.join(map(re.escape, replacements)), lambda m: replacements[m[0]], template)


def prepare_unit(hostname):
    hostname = host(hostname)
    return f'''[Unit]
Description=DataManOne explicit schema and static asset preparation
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=datamanone
Group=datamanone
WorkingDirectory=/opt/datamanone
EnvironmentFile=/etc/datamanone/server.env
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=HOME=/opt/datamanone
ExecStart=/opt/datamanone/.venv/bin/python -m operations.native_install check-env --host {hostname}
ExecStart=/opt/datamanone/.venv/bin/python -m operations.native_install check-runtime --host {hostname}
ExecStart=/opt/datamanone/.venv/bin/python manage.py check --deploy --fail-level ERROR
ExecStart=/opt/datamanone/.venv/bin/python manage.py makemigrations --check --dry-run
ExecStart=/opt/datamanone/.venv/bin/python manage.py migrate --noinput
ExecStart=/opt/datamanone/.venv/bin/python manage.py collectstatic --noinput
TimeoutStartSec=1800
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/datamanone/staticfiles
UMask=0022
'''


def environment_errors(env, hostname):
    from operations.preflight import check
    hostname = host(hostname)
    errors = check(env)
    if env.get('DMO_DEBUG') != '0': errors.append('Native installation requires DMO_DEBUG=0')
    if env.get('DMO_TRUST_PROXY') != '1': errors.append('Native Nginx requires DMO_TRUST_PROXY=1')
    if env.get('DMO_ALLOWED_HOSTS') != hostname: errors.append('Allowed host must exactly match native Nginx hostname')
    if env.get('DMO_CSRF_ORIGINS') != 'https://' + hostname: errors.append('CSRF origin must match HTTPS hostname')
    if env.get('DMO_SSO_ENABLED') == '1': errors.append('Default native proxy does not support external identity headers')
    if env.get('DMO_REQUIRE_AGENT_MTLS') == '1' or env.get('DMO_AGENT_CERT_MAP'):
        errors.append('Default native proxy is not configured for mTLS; configure a separately reviewed mTLS deployment')
    # The default native profile requires local MFA; alternate IdP profiles need separate review.
    if env.get('DMO_LOCAL_MFA') != '1': errors.append('Default native production profile requires local MFA')
    if env.get('DMO_OIDC_ENABLED') == '1' or env.get('DMO_SAML_ENABLED') == '1':
        errors.append('Direct federated identity requires a separately reviewed deployment profile')
    token = env.get('DMO_METRICS_TOKEN', '')
    if not re.fullmatch(r'[A-Za-z0-9_-]{32,256}', token): errors.append('Metrics token must be 32–256 URL-safe characters')
    return errors


def connection_failure_category(exc):
    """Return fixed labels, never raw exception text or connection settings."""
    cause = exc.__cause__ or exc
    state = getattr(cause, 'sqlstate', None)
    message = str(cause).lower()
    if state == '28P01' or 'password authentication failed' in message:
        return 'authentication'
    if 'pg_hba.conf' in message or state == '28000':
        return 'authentication-policy'
    if 'certificate' in message or 'ssl error' in message or 'ssl syscall' in message or 'tls' in message:
        return 'tls-or-certificate'
    if 'permission denied' in message or state == '42501':
        return 'permission'
    if 'connection refused' in message or 'timeout' in message or 'timed out' in message or 'could not translate host' in message:
        return 'network-or-endpoint'
    if state and state.startswith('42'):
        return 'database-query'
    return 'unclassified'


def runtime_database_errors(connection):
    """Read-only checks of the actual native database connection, not merely its settings."""
    if connection.vendor != 'postgresql':
        return ['Native production requires PostgreSQL']
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_is_in_recovery(), current_setting('transaction_read_only'), "
                           "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), "
                           "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user), "
                           "EXISTS (SELECT 1 FROM pg_roles r WHERE "
                           "(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls "
                           "OR r.rolname IN ('pg_read_all_data','pg_write_all_data','pg_read_server_files',"
                           "'pg_write_server_files','pg_execute_server_program','pg_signal_backend',"
                           "'pg_checkpoint','pg_create_subscription','pg_maintain')) "
                           "AND (r.rolname IN (current_user, session_user) "
                           "OR pg_has_role(current_user, r.oid, 'MEMBER') "
                           "OR pg_has_role(session_user, r.oid, 'MEMBER')))")
            row = cursor.fetchone()
    except Exception as exc:
        return ['PostgreSQL connection or runtime check failed (' + connection_failure_category(exc) + '); inspect private database logs']
    if not isinstance(row, (tuple, list)) or len(row) != 5 or any(type(row[i]) is not bool for i in (0, 2, 3, 4)) or row[1] not in ('on', 'off'):
        return ['Invalid PostgreSQL runtime response']
    errors = []
    if row[:2] != (False, 'off'): errors.append('PostgreSQL must be writable and not in recovery')
    if row[2] is not True: errors.append('PostgreSQL connection must use TLS')
    if row[3] is not False: errors.append('Application database role must not be superuser')
    if row[4] is not False: errors.append('Application database role has prohibited cluster-wide privileges or memberships')
    return errors


def runtime_errors(env, hostname):
    errors = environment_errors(env, hostname)
    if errors:
        return errors
    try:
        os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
        import django
        django.setup()
        from django.conf import settings
        from django.db import connection
        import tempfile
        with tempfile.NamedTemporaryFile(prefix='.dmo-write-probe-', dir=settings.STATIC_ROOT):
            pass
        errors.extend(runtime_database_errors(connection))
    except Exception as exc:
        errors.append('Native runtime initialization failed: ' + type(exc).__name__)
    return errors


def bundle(out, hostname, cert, key):
    # All validation precedes output creation. No overwrite, no live configuration changes.
    contents = {'datamanone.conf': nginx_config(hostname, cert, key),
                'datamanone-prepare.service': prepare_unit(hostname)}
    for name in UNITS:
        source = ROOT / 'deploy' / name
        if not source.exists(): source = ROOT / 'deploy/enterprise' / name
        contents[name] = source.read_text()
        if name.endswith('.service'):
            contents[name] = contents[name].replace('WorkingDirectory=/opt/datamanone\n', 'WorkingDirectory=/opt/datamanone\nEnvironment=HOME=/opt/datamanone\n', 1)
        if name == 'datamanone.service':
            contents[name] = contents[name].replace('ExecStart=', 'ExecStartPre=/opt/datamanone/.venv/bin/python -m operations.native_install check-env --host ' + host(hostname) + '\nExecStart=', 1)
    out = Path(out)
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, content in contents.items():
        (out / name).write_text(content, encoding='utf-8')
    return tuple(contents)


def copy_source(out, root=ROOT):
    from operations.release import verify, source_files, MANIFEST
    root = Path(root)
    verify(root)
    out = Path(out)
    out.mkdir(mode=0o755, parents=False, exist_ok=False)
    for name, path in source_files(root):
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        target.chmod(0o644)
    for name in (MANIFEST, MANIFEST + '.sig'):
        if (root / name).exists():
            shutil.copyfile(root / name, out / name)
            (out / name).chmod(0o644)
    verify(out)


def verify_wheelhouse(directory):
    from operations.release import digest
    directory = Path(directory)
    manifest = directory / 'SHA256SUMS'
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 1024 * 1024:
        raise ValueError('Invalid wheel checksum manifest')
    declared = {}
    for line in manifest.read_text(encoding='ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64}) [ *](?:\./)?([A-Za-z0-9_.+-]+\.whl)', line)
        if not match or match[2] in declared: raise ValueError('Invalid or duplicate wheel checksum entry')
        declared[match[2]] = match[1]
    if not declared: raise ValueError('Empty wheelhouse')
    actual = {p.name: p for p in directory.iterdir() if p.name != 'SHA256SUMS'}
    if set(actual) != set(declared): raise ValueError('Wheelhouse contains missing or unlisted files')
    for name, path in actual.items():
        if path.is_symlink() or not path.is_file() or digest(path) != declared[name]:
            raise ValueError('Wheel file integrity failure')
    return len(actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    gen = sub.add_parser('bundle'); gen.add_argument('--out', required=True); gen.add_argument('--host', required=True); gen.add_argument('--cert', required=True); gen.add_argument('--key', required=True)
    val = sub.add_parser('check-env'); val.add_argument('--host', required=True)
    runtime = sub.add_parser('check-runtime'); runtime.add_argument('--host', required=True)
    cp = sub.add_parser('copy-source'); cp.add_argument('--out', required=True)
    wh = sub.add_parser('verify-wheelhouse'); wh.add_argument('directory')
    args = parser.parse_args()
    if args.command == 'bundle':
        bundle(args.out, args.host, args.cert, args.key)
        print('Deployment templates generated; no services installed or started.')
    elif args.command == 'verify-wheelhouse':
        print(f'{verify_wheelhouse(args.directory)} wheel checksums verified; publisher trust not established.')
    elif args.command == 'copy-source':
        copy_source(args.out)
        print('Verified release files copied to a new directory.')
    else:
        errors = (runtime_errors if args.command == 'check-runtime' else environment_errors)(os.environ, args.host)
        if not errors: print(args.command + ': passed')
        for err in errors: print(err, file=sys.stderr)
        return int(bool(errors))
    return 0

if __name__ == '__main__': sys.exit(main())
