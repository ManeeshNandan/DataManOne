import json
import unittest
from agent.parsers import parse
from operations.compatibility import UID


class MySQLGeneralTests(unittest.TestCase):
    def event(self, **changes):
        return parse(json.dumps({'event_time': '2026-12-05T12:34:56.123456Z', 'thread_id': '42', 'operation': 'SELECT', **changes}), 'mysql-general-json', UID)

    def test_received_operations_unknown(self):
        for op in ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'LOGIN', 'LOGOUT', 'UNKNOWN'):
            row = self.event(operation=op)
            self.assertEqual((row['operation'], row['status'], row['session']), (op, 'unknown', '42'))
            self.assertIsNone(row['rows'])

    def test_raw_query_or_outcome_rejected(self):
        for extra in ({'query': 'synthetic'}, {'status': 'success'}, {'argument': 'synthetic'}):
            with self.assertRaises(ValueError): self.event(**extra)

    def test_bad_thread_rejected(self):
        for thread in (True, 42, '-1', '1e2', str(2**64)):
            with self.assertRaises(ValueError): self.event(thread_id=thread)

    def test_timestamp_requires_utc(self):
        for stamp in ('2026-12-05T12:34:56', '2026-12-05T12:34:56.123456+05:30', '2026-13-05T12:34:56.123456Z'):
            with self.assertRaises(ValueError): self.event(event_time=stamp)

    def test_operation_allowlist(self):
        for op in ('SELECT x', 'select', [], None):
            with self.assertRaises(ValueError): self.event(operation=op)

    def test_duplicate_keys_rejected(self):
        raw = '{"event_time":"2026-12-05T12:34:56.123456Z","thread_id":"42","operation":"SELECT","operation":"DELETE"}'
        with self.assertRaises(ValueError): parse(raw, 'mysql-general-json', UID)
