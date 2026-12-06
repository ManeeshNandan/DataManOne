import unittest
from unittest.mock import Mock
from agent.kafka_client import KafkaDeliveryError
from ci.kafka_secure_probe import require_topic_denial, send_on
from operations.ci_report_contract import CONNECTORS, fields


class ActiveProducerRetirementTests(unittest.TestCase):
    def test_same_producer_object_and_explicit_denial(self):
        client=Mock()
        client.send.side_effect=[{'accepted':1,'duplicates':0},KafkaDeliveryError([29],1,0)]
        send_on(client,4)
        require_topic_denial(lambda:send_on(client,98),29)
        self.assertEqual(client.send.call_count,2)
        first,second=client.send.call_args_list
        self.assertEqual(first.args[0],'events')
        self.assertNotEqual(first.args[1][0]['source_id'],second.args[1][0]['source_id'])

    def test_uncertain_or_unrelated_failure_is_not_authorization_evidence(self):
        for error in (KafkaDeliveryError([-185],1,0),KafkaDeliveryError([29],1,1),
                      KafkaDeliveryError([29],0,0),KafkaDeliveryError([29,7],1,0),
                      TimeoutError('unconfirmed')):
            action=Mock(side_effect=error)
            with self.assertRaises(type(error)):
                require_topic_denial(action,29)
        with self.assertRaises(RuntimeError):
            require_topic_denial(Mock(return_value=None),29)

    def test_evidence_cannot_overclaim_continuous_session(self):
        _,expected=CONNECTORS['kafka-secure-evidence']
        self.assertEqual(expected['ordered_records_verified'],6)
        for name in ('active_old_producer_pre_retirement_write','same_producer_retirement_denied',
                     'denied_records_absent'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{name:False}),expected)
        with self.assertRaises(ValueError):
            fields(dict(expected,continuous_tcp_session_qualified=True),expected)
