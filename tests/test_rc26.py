import json
import unittest
from agent.parsers import parse
from agent.poll_audit import make_event, poll_window
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from operations.compatibility import UID, STAMP


class SQLServerOutcomeTests(unittest.TestCase):
    def event(self, action, succeeded):
        return parse(json.dumps({'event_time': STAMP, 'action_name': action, 'succeeded': succeeded}), 'sqlserver-json', UID)

    def test_nonlogin_permission_is_not_execution(self):
        for op in ('SELECT','INSERT','UPDATE','DELETE','UNKNOWN'):
            for succeeded in (True, False, None, 1, 'true'):
                with self.subTest(op=op, succeeded=succeeded):
                    self.assertEqual(self.event(op, succeeded)['status'], 'unknown')

    def test_login_outcomes_preserved(self):
        self.assertEqual(self.event('LOGIN', True)['status'], 'success')
        self.assertEqual(self.event('LOGON', False)['status'], 'failed')

    def test_nonboolean_login_outcome_unknown(self):
        for value in (0, 1, 'false', None):
            self.assertEqual(self.event('LOGIN', value)['status'], 'unknown')

    def test_stable_identity_and_exclusion(self):
        row = {'file_name':'lab.sqlaudit','audit_file_offset':100,'sequence_number':1,'event_time':STAMP,'action_name':'SELECT','succeeded':True,'statement':'SYNTHETIC_QUERY_MARKER'}
        event = make_event('sqlserver-json',row,'lab')
        self.assertEqual(event, make_event('sqlserver-json',row,'lab'))
        self.assertNotIn('SYNTHETIC_QUERY_MARKER', json.dumps(event))
        self.assertEqual(event['status'],'unknown')

    def test_same_buffer_distinct_sequence_groups(self):
        row = {'file_name':'lab.sqlaudit','audit_file_offset':100,'sequence_number':1,'event_time':STAMP,'action_name':'SELECT','succeeded':True,'sequence_group_id':'AB01'}
        first = make_event('sqlserver-json', row, 'lab')
        self.assertEqual(first, make_event('sqlserver-json', {**row,'sequence_group_id':'ab01'}, 'lab'))
        self.assertNotEqual(first['source_id'], make_event('sqlserver-json', {**row,'sequence_group_id':'AB02'}, 'lab')['source_id'])

    def test_invalid_sequence_group_rejected(self):
        row = {'file_name':'lab.sqlaudit','audit_file_offset':100,'sequence_number':1,'event_time':STAMP,'action_name':'SELECT'}
        for value in (None, '', 'xyz', '00', 'a', 'ab'*86):
            with self.subTest(value=value), self.assertRaises(ValueError):
                make_event('sqlserver-json', {**row,'sequence_group_id':value}, 'lab')

    def test_ambiguous_window_stops_before_delivery(self):
        row = {'file_name':'lab.sqlaudit','audit_file_offset':100,'sequence_number':1,'event_time':STAMP,'action_name':'SELECT','sequence_group_id':'ab01'}
        client = Mock()
        start = datetime.now(timezone.utc)
        with self.assertRaises(ValueError):
            poll_window(client, 'sqlserver-json', 'lab', start, start+timedelta(seconds=1), reader=lambda *_: [row,row])
        client.send.assert_not_called()
