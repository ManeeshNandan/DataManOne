import json
import unittest
from agent.parsers import parse
from operations.compatibility import UID


class MariaDBAuditTests(unittest.TestCase):
    def event(self, op, rest, prefix='20261205 12:34:56,dbhost,reader,127.0.0.1,1,2,'):
        return parse(prefix + op + ',' + rest + '\n', 'mariadb-utc-csv', UID)

    def test_read_access_is_not_execution_success(self):
        row = self.event('READ', 'lab,sample,')
        self.assertEqual((row['operation'], row['status'], row['object_name']), ('SELECT', 'unknown', 'lab.sample'))
        self.assertEqual(row['occurred_at'], '2026-12-05T12:34:56+00:00')
        self.assertEqual(row['client_ip'], '127.0.0.1')

    def test_write_does_not_guess_sql_verb(self):
        row = self.event('WRITE', 'lab,sample,0')
        self.assertEqual((row['operation'], row['status']), ('UNKNOWN', 'unknown'))

    def test_query_content_never_forwarded(self):
        self.assertIsNone(self.event('QUERY', "lab,'SELECT a,b FROM sample',0"))

    def test_connection_outcomes(self):
        for op, code, expected in [('CONNECT', '0', ('LOGIN', 'success')), ('FAILED_CONNECT', '1045', ('LOGIN', 'failed')), ('DISCONNECT', '0', ('LOGOUT', 'success'))]:
            row = self.event(op, ',,' + code)
            self.assertEqual((row['operation'], row['status']), expected)
            self.assertEqual(row['object_name'], '')

    def test_ambiguous_and_invalid_metadata_rejected(self):
        for op, rest in [('READ', 'lab,a,b,0'), ('READ', 'lab,SELECT x,0'), ('READ', 'lab,sample,bad'), ('CONNECT', ',,1045'), ('FAILED_CONNECT', ',,0')]:
            with self.subTest(op=op, rest=rest), self.assertRaises(ValueError): self.event(op, rest)

    def test_malformed_prefix_rejected(self):
        for prefix in ('20261205 12:34:56,dbhost,reader,127.0.0.1,bad,2,', '20261305 12:34:56,dbhost,reader,127.0.0.1,1,2,'):
            with self.assertRaises(ValueError): self.event('READ', 'lab,sample,', prefix)

    def test_metadata_only_contract(self):
        row = self.event('READ', 'lab,sample,0')
        self.assertNotIn('query', json.dumps(row))
        self.assertNotIn('dbhost', json.dumps(row))
