"""Disposable PostgreSQL 16 CI role and masked-view qualification."""
import os
import secrets
import uuid
from django.db import connection
from django.test import TransactionTestCase
from enterprise.protection import protection_sql


class NativeProtectionLab(TransactionTestCase):
    def test_masked_view_and_unsafe_privilege_rollback(self):
        if (connection.vendor != 'postgresql'
                or os.getenv('GITHUB_ACTIONS') != 'true'
                or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted'
                or connection.settings_dict['HOST'] != '127.0.0.1'
                or connection.settings_dict['NAME'] != 'test_datamanone'
                or connection.settings_dict['USER'] != 'dmo_test'):
            self.skipTest('Dedicated hosted PostgreSQL test database required')

        import psycopg
        from psycopg import sql
        suffix = uuid.uuid4().hex
        owner, reader, parent = ('dmo_' + kind + '_' + suffix for kind in ('owner', 'reader', 'parent'))
        source, safe = 'src_' + suffix, 'safe_' + suffix
        password = secrets.token_urlsafe(32)
        config = connection.settings_dict
        params = dict(host=config['HOST'], port=config['PORT'] or 5432,
                      dbname=config['NAME'], connect_timeout=5, sslmode='disable')
        ident = sql.Identifier
        with psycopg.connect(**params, user=config['USER'], password=config['PASSWORD'],
                             autocommit=True) as admin:
            try:
                admin.execute(sql.SQL('CREATE ROLE {} NOLOGIN').format(ident(owner)))
                admin.execute(sql.SQL('CREATE ROLE {} NOLOGIN').format(ident(parent)))
                admin.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {}').format(
                    ident(reader), sql.Literal(password)))
                for schema in (source, safe):
                    admin.execute(sql.SQL('CREATE SCHEMA {} AUTHORIZATION {}').format(
                        ident(schema), ident(owner)))
                admin.execute(sql.SQL('SET ROLE {}').format(ident(owner)))
                table = ident(source, 'records')
                view = ident(safe, 'masked')
                admin.execute(sql.SQL('CREATE TABLE {} (id integer, private text, restricted_value text)').format(table))
                admin.execute(sql.SQL('INSERT INTO {} VALUES (%s,%s,%s),(%s,%s,%s)').format(table),
                              (1, 'synthetic', 'hidden', 2, None, 'hidden'))
                admin.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(ident(source), ident(reader)))
                admin.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(table, ident(reader)))
                plan = protection_sql(source, 'records', safe, 'masked', reader,
                                      {'id': 'pass', 'private': 'redact', 'restricted_value': 'null'})

                # A column grant to PUBLIC survives table-level revocation.
                admin.execute(sql.SQL('GRANT SELECT (private) ON {} TO PUBLIC').format(table))
                with self.assertRaises(psycopg.errors.RaiseException):
                    admin.execute(plan, prepare=False)
                admin.execute('ROLLBACK')
                self.assertIsNone(admin.execute('SELECT to_regclass(%s)', (safe + '.masked',)).fetchone()[0])
                self.assertTrue(admin.execute('SELECT has_table_privilege(%s,%s,%s)',
                                              (reader, source + '.records', 'SELECT')).fetchone()[0])
                admin.execute(sql.SQL('REVOKE SELECT (private) ON {} FROM PUBLIC').format(table))

                # Even non-inheriting membership can provide a SET ROLE path.
                admin.execute('RESET ROLE')
                admin.execute(sql.SQL('GRANT {} TO {} WITH INHERIT FALSE').format(ident(parent), ident(reader)))
                admin.execute(sql.SQL('SET ROLE {}').format(ident(owner)))
                with self.assertRaises(psycopg.errors.RaiseException):
                    admin.execute(plan, prepare=False)
                admin.execute('ROLLBACK')
                self.assertIsNone(admin.execute('SELECT to_regclass(%s)', (safe + '.masked',)).fetchone()[0])
                admin.execute('RESET ROLE')
                admin.execute(sql.SQL('REVOKE {} FROM {}').format(ident(parent), ident(reader)))
                admin.execute(sql.SQL('SET ROLE {}').format(ident(owner)))

                # CREATE on the protected schema must abort the plan as well.
                admin.execute(sql.SQL('GRANT CREATE ON SCHEMA {} TO {}').format(ident(safe), ident(reader)))
                with self.assertRaises(psycopg.errors.RaiseException):
                    admin.execute(plan, prepare=False)
                admin.execute('ROLLBACK')
                self.assertIsNone(admin.execute('SELECT to_regclass(%s)', (safe + '.masked',)).fetchone()[0])
                admin.execute(sql.SQL('REVOKE CREATE ON SCHEMA {} FROM {}').format(ident(safe), ident(reader)))

                admin.execute(plan, prepare=False)
                with psycopg.connect(**params, user=reader, password=password, autocommit=True) as client:
                    rows = client.execute(sql.SQL('SELECT * FROM {} ORDER BY id').format(view)).fetchall()
                    self.assertEqual(rows, [(1, '[REDACTED]', None), (2, None, None)])
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                        client.execute(sql.SQL('SELECT private FROM {}').format(table))
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                        client.execute(sql.SQL('UPDATE {} SET id = 3').format(view))
            finally:
                admin.execute('ROLLBACK')
                admin.execute('RESET ROLE')
                for schema in (safe, source):
                    admin.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(ident(schema)))
                for role in (reader, parent, owner):
                    admin.execute(sql.SQL('DROP ROLE IF EXISTS {}').format(ident(role)))
