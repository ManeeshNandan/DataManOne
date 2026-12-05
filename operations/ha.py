"""Validated libpq primary-selection options; promotion is external."""
from operations.setup_config import host


def database_options(env):
    hosts = [host(x.strip()) for x in env['DMO_DB_HOST'].split(',')]
    if len(hosts) > 8 or len(set(hosts)) != len(hosts):
        raise ValueError('Specify one to eight unique database hosts')
    ports = env.get('DMO_DB_PORT', '5432').split(',')
    if len(ports) not in (1, len(hosts)) or any(not p.isascii() or not p.isdecimal() or not 1 <= int(p) <= 65535 for p in ports):
        raise ValueError('Invalid database ports')
    timeout = int(env.get('DMO_DB_CONNECT_TIMEOUT', '5'))
    if not 2 <= timeout <= 30:
        raise ValueError('Connection timeout must be 2–30 seconds')
    sslmode = env.get('DMO_DB_SSLMODE', 'verify-full')
    if env.get('DMO_DEBUG') != '1' and sslmode != 'verify-full':
        raise ValueError('Production database TLS requires verify-full')
    opts = {'sslmode': sslmode, 'connect_timeout': timeout, 'target_session_attrs': 'read-write'}
    if sslmode == 'verify-full':
        # GSS encryption can otherwise take precedence over the required TLS session.
        opts['gssencmode'] = 'disable'
    if env.get('DMO_DB_SSLROOTCERT'):
        opts['sslrootcert'] = env['DMO_DB_SSLROOTCERT']
    return {'HOST': ','.join(hosts), 'PORT': ','.join(ports), 'OPTIONS': opts,
            'CONN_HEALTH_CHECKS': True, 'CONN_MAX_AGE': 60}


def writable(result):
    return result == (False, 'off')
