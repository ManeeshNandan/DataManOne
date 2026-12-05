import json
import unittest
from agent.parsers import parse
from operations.compatibility import UID


class MongoProfileTests(unittest.TestCase):
    def event(self, **changes):
        return parse(json.dumps({'event_time': '2026-12-05T12:34:56.123Z', 'namespace': 'lab.sample', 'operation': 'SELECT', **changes}), 'mongo-profile-json', UID)

    def test_crud_metadata_only(self):
        for op in ('SELECT', 'INSERT', 'UPDATE', 'DELETE'):
            row = self.event(operation=op)
            self.assertEqual((row['operation'], row['status'], row['database'], row['object_name']), (op, 'unknown', 'lab', 'lab.sample'))
            self.assertIsNone(row['rows'])

    def test_query_and_status_fields_rejected(self):
        for fields in ({'command': {'find': 'sample'}}, {'filter': {'secret': 'synthetic'}}, {'status': 'success'}, {'nreturned': 1}):
            with self.assertRaises(ValueError): self.event(**fields)

    def test_namespace_validation(self):
        for ns in (None, 'lab', 'lab.a.b', 'lab.bad space', 'lab.' + 'a'*129):
            with self.assertRaises(ValueError): self.event(namespace=ns)

    def test_timestamp_validation(self):
        for stamp in ('2026-12-05T12:34:56', '2026-12-05T12:34:56.123+05:30', '2026-13-05T12:34:56.123Z'):
            with self.assertRaises(ValueError): self.event(event_time=stamp)

    def test_operation_allowlist(self):
        for op in ('LOGIN', 'SELECT x', 'select', [], None):
            with self.assertRaises(ValueError): self.event(operation=op)

    def test_duplicate_keys_rejected(self):
        raw = '{"event_time":"2026-12-05T12:34:56.123Z","namespace":"lab.sample","operation":"SELECT","operation":"DELETE"}'
        with self.assertRaises(ValueError): parse(raw, 'mongo-profile-json', UID)
