import json
import unittest
from agent.parsers import parse
from agent.poll_audit import make_event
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
