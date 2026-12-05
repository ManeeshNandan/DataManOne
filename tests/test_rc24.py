import json
import unittest
from agent.parsers import parse
from agent.clickhouse_audit import result_rows
from agent.poll_audit import make_event
from operations.compatibility import UID, STAMP


class ClickHouseAuditTests(unittest.TestCase):
    def record(self, **kwargs):
        return dict(event_time=STAMP, type='QueryFinish', query_kind='Select', query_id='lab-id', hostname='lab', result_rows='7', **kwargs)

    def test_quoted_uint64(self):
        event = parse(json.dumps(self.record()), 'clickhouse-json', UID)
        self.assertEqual((event['rows'], event['status']), (7, 'success'))

    def test_row_count_validation(self):
        for val in (True, -1, '1.5', ' 7', 2**63, str(2**64), 'NaN'):
            with self.subTest(val=val), self.assertRaises(ValueError): result_rows(val)
        self.assertIsNone(result_rows(None))
        self.assertEqual(result_rows(0), 0)

    def test_query_failure_and_start_not_success(self):
        for kind, status in [('ExceptionBeforeStart','failed'), ('ExceptionWhileProcessing','failed'), ('QueryStart','unknown')]:
            row = self.record(); row['type'] = kind
            event = parse(json.dumps(row), 'clickhouse-json', UID)
            self.assertEqual(event['status'], status)
            self.assertIsNone(event['rows'])

    def test_unknown_type_ignored(self):
        row = self.record(); row['type'] = 'Other'
        self.assertIsNone(parse(json.dumps(row), 'clickhouse-json', UID))

    def test_duplicate_json_fields_rejected(self):
        raw = json.dumps(self.record()).replace('"type":', '"type":"QueryStart","type":')
        with self.assertRaises(ValueError): parse(raw, 'clickhouse-json', UID)

    def test_poll_identity_and_query_exclusion(self):
        row = self.record(query='SYNTHETIC_RAW_QUERY_MARKER')
        event = make_event('clickhouse-json', row, 'lab-source')
        self.assertEqual(event, make_event('clickhouse-json', row, 'lab-source'))
        self.assertNotIn('SYNTHETIC_RAW_QUERY_MARKER', json.dumps(event))
