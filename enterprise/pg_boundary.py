"""Verified TLS and read-only backend guard for trusted query catalogues."""
from contextlib import contextmanager

CHECK = """SELECT s.ssl, pg_catalog.current_setting('transaction_read_only') = 'on',
    current_user = session_user,
    NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
    FROM pg_catalog.pg_stat_ssl s CROSS JOIN pg_catalog.pg_roles r
    WHERE s.pid = pg_catalog.pg_backend_pid() AND r.rolname = current_user"""


def verify_backend(cursor):
    cursor.execute(CHECK)
    result = cursor.fetchone()
    if not isinstance(result, (tuple, list)) or len(result) != 4 or any(value is not True for value in result):
        raise PermissionError('Verified TLS and an unprivileged read-only backend required')


@contextmanager
def read_connection(dsn):
    import psycopg
    # libpq ignores sslmode for Unix sockets and may prefer GSS to TLS.
    with psycopg.connect(dsn, sslmode='verify-full', gssencmode='disable', connect_timeout=5) as conn:
        conn.read_only = True
        with conn.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = '5s'")
            cur.execute("SET LOCAL lock_timeout = '2s'")
            verify_backend(cur)
        yield conn
