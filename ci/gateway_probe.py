"""Real mTLS wire gateway and PostgreSQL backend; synthetic native CI only."""
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from wire.postgres import Handler, Server, SSL_REQUEST, PROTOCOL, cstr, packet, read_exact
from wire.catalog import validate_catalog
from enterprise.query_gateway import authorize, execute

PRIVATE = 'DMO_PRIVATE_SYNTHETIC'
HIDDEN = 'DMO_HIDDEN_SYNTHETIC'
NULLABLE = 'DMO_NULL_SYNTHETIC'
COLS = ['id', 'secret', 'hidden', 'nullable']
BASE = 'SELECT id, secret, hidden, nullable FROM public.dmo_gateway_sample WHERE id='


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def frames(sock, startup=False):
    result = []
    while len(result) < 64:
        kind = read_exact(sock, 1)
        body = read_exact(sock, struct.unpack('!I', read_exact(sock, 4))[0] - 4)
        result.append((kind, body))
        if kind == b'Z' or (startup and kind == b'E'):
            return result
    raise RuntimeError('Excessive wire responses')


def query(sock, sql):
    sock.sendall(packet(b'Q', cstr(sql)))
    return frames(sock)


def result_row(result):
    require([k for k, _ in result] == [b'T', b'D', b'C', b'Z'], 'Unexpected simple result')
    data = result[1][1]
    count = struct.unpack('!H', data[:2])[0]
    offset, row = 2, []
    for _ in range(count):
        size = struct.unpack('!i', data[offset:offset+4])[0]
        offset += 4
        row.append(None if size == -1 else data[offset:offset+size].decode('utf-8'))
        offset += max(0, size)
    require(offset == len(data) and count == len(COLS), 'Malformed row')
    return row


def run(work, lab):
    require(os.getenv('GITHUB_ACTIONS') == 'true' and os.getenv('RUNNER_ENVIRONMENT') == 'github-hosted', 'Disposable CI required')
    require(str(work).startswith('/tmp/dmo-ci.') and lab.parent == work, 'Disposable lab path required')
    key = secrets.token_hex(32)
    os.environ['DMO_MASK_KEY'] = key
    mask = {'id': 'pass', 'secret': {'reader': 'redact', 'reviewer': 'hmac'}, 'nullable': 'null'}
    entry = {'organisation_id': 1, 'roles': ['reader', 'reviewer'], 'sql': BASE + '1', 'columns': COLS,
             'dsn_env': 'DMO_WIRE_DSN_LAB', 'masking': mask, 'max_rows': 1}
    typed = {**entry, 'sql': BASE + '$1::int4', 'parameters': ['int4'], 'binary_parameters': True, 'binary_text_results': True}
    privileged = {**entry, 'sql': BASE + '01', 'dsn_env': 'DMO_WIRE_DSN_PRIV'}
    actors = {}
    for actor in ('reader', 'reviewer', 'outsider'):
        cert = ssl.PEM_cert_to_DER_cert((lab/(actor+'.crt')).read_text())
        actors[hashlib.sha256(cert).hexdigest()] = {'organisation_id': 2 if actor == 'outsider' else 1,
            'role': actor, 'user': actor, 'database': 'reporting'}
    catalog = validate_catalog({'principals': actors, 'queries': {'simple': entry, 'typed': typed, 'privileged': privileged}})
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_verify_locations(work/'ca.crt')
    tls.load_cert_chain(work/'tls.crt', work/'tls.key')
    expected = hmac.new(key.encode(), PRIVATE.encode(), hashlib.sha256).hexdigest()
    with Server(('127.0.0.1', 0), Handler) as server:
        server.tls, server.catalog = tls, catalog
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        @contextmanager
        def connect(actor=None, user=None):
            ctx = ssl.create_default_context(cafile=str(work/'ca.crt'))
            if actor:
                ctx.load_cert_chain(lab/(actor+'.crt'), lab/(actor+'.key'))
            with socket.create_connection(server.server_address, timeout=10) as raw:
                raw.sendall(struct.pack('!II', 8, SSL_REQUEST))
                require(read_exact(raw, 1) == b'S', 'TLS refused')
                with ctx.wrap_socket(raw, server_hostname='127.0.0.1') as secure:
                    start = struct.pack('!I', PROTOCOL) + b'user\0' + cstr(user or actor or 'reader') + b'database\0reporting\0\0'
                    secure.sendall(struct.pack('!I', len(start)+4)+start)
                    yield secure, frames(secure, startup=True)
        try:
            with connect('reader') as (sock, login):
                require(login[0][0] == b'R', 'Reader authentication failed')
                require(query(sock, 'SELECT * FROM public.dmo_gateway_sample')[0][0] == b'E', 'Unapproved query accepted')
                require(query(sock, privileged['sql'])[0][0] == b'E', 'Privileged backend accepted')
                require(result_row(query(sock, entry['sql'])) == ['1', '[REDACTED]', '[REDACTED]', None], 'Reader masking failure')
                parse = b's\0' + cstr(typed['sql']) + struct.pack('!HI', 1, 23)
                bind = b'p\0s\0' + struct.pack('!HHHiiHH', 1, 1, 1, 4, 1, 1, 1)
                sock.sendall(packet(b'P', parse)+packet(b'B', bind)+packet(b'D', b'Pp\0')+packet(b'E', b'p\0'+bytes(4))+packet(b'S'))
                response = frames(sock)
                require([k for k, _ in response] == [b'1', b'2', b'T', b'D', b'C', b'Z'], 'Typed query failed')
                require(result_row(response[2:]) == ['1', '[REDACTED]', '[REDACTED]', None], 'Typed masking failure')
            with connect('reviewer') as (sock, login):
                require(login[0][0] == b'R' and result_row(query(sock, entry['sql'])) == ['1', expected, '[REDACTED]', None], 'Role-specific HMAC failure')
            with connect('outsider') as (sock, login):
                require(login[0][0] == b'R' and query(sock, entry['sql'])[0][0] == b'E', 'Cross-organisation query accepted')
            with connect('reader', 'reviewer') as (_, login):
                require(login[0][0] == b'E', 'Certificate identity mismatch accepted')
            try:
                with connect() as (_, login):
                    require(login[0][0] != b'R', 'Missing client certificate accepted')
            except (OSError, EOFError):
                pass
        finally:
            server.shutdown()
            thread.join(5)
    http = {**entry, 'roles': ['reader'], 'sql': BASE+'%(id)s', 'parameters': ['id'], 'dsn_env': 'DMO_GATEWAY_DSN_LAB'}
    selected = authorize({'q': http}, 'q', 1, 'reader', {'id': 1})
    result = execute(selected, {'id': 1}, role='reader')
    require(result == {'columns': COLS, 'rows': [[1, '[REDACTED]', '[REDACTED]', None]], 'truncated': False}, 'Named-query masking failure')
    import psycopg
    from psycopg.conninfo import make_conninfo
    from enterprise.pg_boundary import read_connection
    wrong = make_conninfo(os.environ['DMO_WIRE_DSN_LAB'], host='wrong.invalid', hostaddr='127.0.0.1')
    try:
        with read_connection(wrong):
            raise RuntimeError('Incorrect backend hostname accepted')
    except psycopg.OperationalError:
        pass
    return {'status': 'passed', 'scope': 'Restricted PostgreSQL 16 gateway: real backend TLS, mTLS simple and typed binary queries, named-query execution',
            'approved_queries': True, 'unapproved_queries_denied': True, 'organisation_scope': True,
            'certificate_identity': True, 'role_masks': True, 'privileged_backend_denied': True,
            'wrong_backend_hostname_denied': True, 'production_approved': False}


if __name__ == '__main__':
    result = run(Path(sys.argv[1]), Path(sys.argv[2]))
    with Path(sys.argv[3]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('Native restricted gateway qualification passed')
