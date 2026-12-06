import unittest
from types import SimpleNamespace
from unittest.mock import Mock, MagicMock, patch
from enterprise.pg_boundary import CHECK, read_connection, verify_backend
from enterprise.query_gateway import authorize


class GatewayBoundaryTests(unittest.TestCase):
    def test_exact_backend_checks(self):
        cursor = Mock()
        cursor.fetchone.return_value = (True, True, True, True)
        verify_backend(cursor)
        cursor.execute.assert_called_once_with(CHECK)
        for result in (None, (True, True, True), (False, True, True, True), (True, False, True, True), (True, True, False, True), (True, True, True, False), (1, True, True, True)):
            cursor.fetchone.return_value = result
            with self.subTest(result=result), self.assertRaises(PermissionError):
                verify_backend(cursor)

    def test_connection_requires_verified_tls_and_readonly(self):
        conn = MagicMock()
        conn.__enter__.return_value = conn
        cur = conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = (True, True, True, True)
        driver = SimpleNamespace(connect=Mock(return_value=conn))
        with patch.dict('sys.modules', {'psycopg': driver}):
            with read_connection('lab') as verified:
                self.assertIs(verified, conn)
                self.assertIs(conn.read_only, True)
                cur.execute.assert_any_call(CHECK)
        driver.connect.assert_called_once_with('lab', sslmode='verify-full', gssencmode='disable', connect_timeout=5)

    def test_rejected_backend_never_yields(self):
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.cursor.return_value.__enter__.return_value.fetchone.return_value = (False, True, True, True)
        driver = SimpleNamespace(connect=Mock(return_value=conn))
        with patch.dict('sys.modules', {'psycopg': driver}), self.assertRaises(PermissionError):
            with read_connection('lab'):
                self.fail('Unverified connection yielded')

    def test_http_scope_requires_exact_roles_and_org(self):
        entry = {'organisation_id': 1, 'roles': ['analyst'], 'parameters': ['id'], 'dsn_env': 'DMO_GATEWAY_DSN_LAB', 'sql': 'SELECT id FROM sample WHERE id=%(id)s', 'columns': ['id']}
        self.assertIs(authorize({'q': entry}, 'q', 1, 'analyst', {'id': 1}), entry)
        for changes, org, role in (({'roles': 'analyst'}, 1, 'analyst'), ({'roles': ['analyst', 'analyst']}, 1, 'analyst'), ({'organisation_id': True}, 1, 'analyst'), ({}, True, 'analyst'), ({}, 2, 'analyst'), ({}, 1, 'anal')):
            with self.subTest(changes=changes, org=org, role=role), self.assertRaises(PermissionError):
                authorize({'q': {**entry, **changes}}, 'q', org, role, {'id': 1})
        for value in (float('nan'), float('inf'), float('-inf')):
            with self.assertRaises(ValueError):
                authorize({'q': entry}, 'q', 1, 'analyst', {'id': value})
