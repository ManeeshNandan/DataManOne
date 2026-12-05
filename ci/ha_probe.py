"""Check the real Django database endpoint in the disposable HA rehearsal."""
import os
import sys
from pathlib import Path


def main():
    if os.environ.get('DMO_CI_LAB') != '1' or os.environ.get('DMO_DB_PORT') != '55431,55433':
        raise RuntimeError('Disposable HA database required')
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import django
    django.setup()
    from django.db import connection
    from operations.native_install import runtime_database_errors
    if runtime_database_errors(connection):
        raise RuntimeError('Writable TLS endpoint required')
    with connection.cursor() as cursor:
        cursor.execute('SELECT inet_server_port(), (SELECT count(*) FROM public.dam_event)')
        row = cursor.fetchone()
    if row != (int(sys.argv[1]), int(sys.argv[2])):
        raise RuntimeError('HA endpoint or event count mismatch')
    print('Expected writable TLS endpoint and event count verified')


if __name__ == '__main__':
    main()
