import unittest
import tempfile
from pathlib import Path
from operations.ha import database_options
from operations.native_install import bundle, connection_failure_category, prepare_unit


class ConnectionQualificationTests(unittest.TestCase):
    def test_verified_tls_has_priority(self):
        opts = database_options({'DMO_DB_HOST': 'db.example.org'})['OPTIONS']
        self.assertEqual(opts['sslmode'], 'verify-full')
        self.assertEqual(opts['gssencmode'], 'disable')
        self.assertEqual(opts['target_session_attrs'], 'read-write')

    def test_isolated_service_home_keeps_sandbox(self):
        self.assertIn('Environment=HOME=/opt/datamanone', prepare_unit('portal.example.org'))
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'bundle'
            bundle(dest, 'portal.example.org', '/ca.crt', '/server.key')
            for name in ('datamanone.service', 'datamanone-maintenance.service', 'datamanone-reports.service'):
                self.assertIn('Environment=HOME=/opt/datamanone', (dest / name).read_text())
            self.assertIn('ProtectHome=true', (dest / 'datamanone.service').read_text())

    def test_fixed_diagnostic_labels(self):
        for message, expected in [('password authentication failed for private-user', 'authentication'),
                                  ('certificate verify failed for private-host', 'tls-or-certificate'),
                                  ('connection refused private-host', 'network-or-endpoint'),
                                  ('permission denied private-file', 'permission'),
                                  ('private-secret', 'unclassified')]:
            with self.subTest(message=message):
                self.assertEqual(connection_failure_category(RuntimeError(message)), expected)

    def test_wrapped_driver_exception(self):
        driver = RuntimeError('private message')
        driver.sqlstate = '42501'
        wrapped = RuntimeError('private connection')
        wrapped.__cause__ = driver
        self.assertEqual(connection_failure_category(wrapped), 'permission')
