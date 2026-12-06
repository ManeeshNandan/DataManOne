import unittest
from unittest.mock import MagicMock
from operations.native_install import runtime_database_errors, prepare_unit


class RuntimeChecks(unittest.TestCase):
    def connection(self, row):
        db = MagicMock(vendor='postgresql')
        db.cursor.return_value.__enter__.return_value.fetchone.return_value = row
        return db

    def test_verified_writable_non_superuser(self):
        self.assertEqual(runtime_database_errors(self.connection((False, 'off', True, False, False))), [])

    def test_rejects_insecure_or_readonly_database(self):
        for row in [(True, 'on', True, False, False), (False, 'on', True, False, False),
                    (False, 'off', False, False, False), (False, 'off', None, False, False),
                    (False, 'off', True, True, True), (False, 'off', True, False, True),
                    (False, 'off', True, False, 0), (False, 'off', True, False), None]:
            with self.subTest(row=row):
                self.assertTrue(runtime_database_errors(self.connection(row)))

    def test_cluster_privilege_check_is_explicit(self):
        db=self.connection((False,'off',True,False,True))
        self.assertIn('Application database role has prohibited cluster-wide privileges or memberships',runtime_database_errors(db))
        sql=db.cursor.return_value.__enter__.return_value.execute.call_args.args[0]
        for flag in ('rolcreaterole','rolcreatedb','rolreplication','rolbypassrls','pg_read_all_data','pg_has_role(session_user'):
            self.assertIn(flag,sql)

    def test_connection_failure_does_not_expose_credentials(self):
        db = self.connection(None)
        db.cursor.side_effect = RuntimeError('sensitive connection information')
        errors = runtime_database_errors(db)
        self.assertTrue(errors)
        self.assertNotIn('sensitive', str(errors))

    def test_runtime_gate_precedes_migration(self):
        unit = prepare_unit('portal.example.org')
        self.assertLess(unit.index('check-env'), unit.index('check-runtime'))
        self.assertLess(unit.index('check-runtime'), unit.index('migrate --noinput'))
