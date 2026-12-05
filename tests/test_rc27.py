import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from agent.parsers import parse
from agent.oracle_audit import oracle_driver_timestamp
from agent.poll_audit import make_event, poll_window
from operations.compatibility import UID, STAMP


class OracleAuditTests(unittest.TestCase):
    def row(self, **changes):
        return {'DBID':1,'INSTANCE_ID':1,'SESSIONID':2,'ENTRY_ID':3,'STATEMENT_ID':4,'EVENT_TIMESTAMP_UTC':STAMP,'ACTION_NAME':'INSERT','RETURN_CODE':0,**changes}

    def test_return_codes(self):
        for code, status in ((0,'success'),(1,'failed'),(942,'failed'),(None,'unknown')):
            self.assertEqual(parse(json.dumps(self.row(RETURN_CODE=code)), 'oracle-json', UID)['status'], status)

    def test_invalid_return_codes(self):
        for code in (True, False, -1, '0', 0.0, 2**31):
            with self.subTest(code=code), self.assertRaises(ValueError):
                parse(json.dumps(self.row(RETURN_CODE=code)), 'oracle-json', UID)

    def test_timestamp_requires_offset(self):
        for stamp in (True, 123, '2026-12-05T00:00:00'):
            with self.assertRaises(ValueError): parse(json.dumps(self.row(EVENT_TIMESTAMP_UTC=stamp)), 'oracle-json', UID)

    def test_driver_timestamp_preserves_instant(self):
        self.assertEqual(oracle_driver_timestamp(datetime(2026,1,1)), '2026-01-01T00:00:00+00:00')
        self.assertEqual(oracle_driver_timestamp(datetime(2026,1,1,5,30,tzinfo=timezone(timedelta(hours=5,minutes=30)))), '2026-01-01T00:00:00+00:00')

    def test_identity_validation_and_marker_exclusion(self):
        row = self.row(SQL_TEXT='SYNTHETIC_MARKER')
        event = make_event('oracle-json',row,'lab')
        self.assertEqual(event, make_event('oracle-json',row,'lab'))
        self.assertNotIn('SYNTHETIC_MARKER', json.dumps(event))
        self.assertNotEqual(event['source_id'], make_event('oracle-json',self.row(ENTRY_ID=4),'lab')['source_id'])
        for value in (None, True, -1, '01', 'x', 2**64):
            with self.assertRaises(ValueError): make_event('oracle-json',self.row(ENTRY_ID=value),'lab')

    def test_duplicate_identity_stops_before_delivery(self):
        client = Mock()
        start = datetime.now(timezone.utc)
        with self.assertRaises(ValueError):
            poll_window(client,'oracle-json','lab',start,start+timedelta(seconds=1),reader=lambda *_:[self.row(),self.row()])
        client.send.assert_not_called()
