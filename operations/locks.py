"""Session advisory lock for singleton scheduled work on PostgreSQL.
Development SQLite deployments must run only one scheduler process.
"""
from contextlib import contextmanager

@contextmanager
def maintenance_lock(connection):
    if connection.vendor != 'postgresql':
        yield True
        return
    key = 1145917233
    with connection.cursor() as cursor:
        cursor.execute('SELECT pg_try_advisory_lock(%s)', [key])
        acquired = cursor.fetchone()[0]
    try:
        yield acquired
    finally:
        if acquired:
            with connection.cursor() as cursor:
                cursor.execute('SELECT pg_advisory_unlock(%s)', [key])
