import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock
from agent.kafka_contract import ingress_mapping, event_batch, process_message
from agent.kafka_client import KafkaClient
from operations.compatibility import UID, STAMP


def event():
    return {'source_id': UID, 'occurred_at': STAMP, 'operation': 'SELECT'}


class KafkaContractTests(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(ingress_mapping(json.dumps({'lab.in': UID}).encode(), 'lab.out'), {'lab.in': UID})
        for raw in (b'{}', b'{"lab.in":"bad"}', b'{"lab.in":1,"lab.in":2}', json.dumps({'lab.out': UID}).encode()):
            with self.assertRaises(ValueError): ingress_mapping(raw, 'lab.out')

    def test_strict_batch(self):
        self.assertEqual(event_batch(json.dumps(event()).encode()), [event()])
        for raw in (b'null', b'[]', b'{"x":NaN}', b'{"source_id":1,"source_id":2}', b'\xff'):
            with self.assertRaises(ValueError): event_batch(raw)

    def test_commit_after_ingest(self):
        consumer, msg, resolve, ingest = Mock(), Mock(), Mock(), Mock()
        msg.error.return_value = None
        msg.topic.return_value = 'lab.in'; msg.partition.return_value = 0; msg.offset.return_value = 4
        msg.value.return_value = json.dumps(event()).encode()
        ingest.return_value = {'accepted': 1, 'duplicates': 0}
        consumer.commit.side_effect = lambda **kw: (ingest.assert_called_once(), [SimpleNamespace(error=None, topic='lab.in', partition=0, offset=5)])[1]
        self.assertEqual(process_message(consumer,msg,{'lab.in':UID},resolve,ingest), ingest.return_value)

    def test_failure_does_not_commit(self):
        consumer, msg, resolve, ingest = Mock(), Mock(), Mock(), Mock()
        msg.error.return_value = None; msg.topic.return_value = 'lab.in'; msg.value.return_value = b'{}'
        with self.assertRaises((ValueError, KeyError)): process_message(consumer,msg,{'lab.in':UID},resolve,ingest)
        msg.value.return_value = json.dumps(event()).encode()
        ingest.side_effect = RuntimeError('database unavailable')
        with self.assertRaises(RuntimeError): process_message(consumer,msg,{'lab.in':UID},resolve,ingest)
        consumer.commit.assert_not_called()

    def test_commit_failure_detected(self):
        consumer, msg, resolve, ingest = Mock(), Mock(), Mock(), Mock()
        msg.error.return_value = None; msg.topic.return_value = 'lab.in'; msg.partition.return_value = 0; msg.offset.return_value = 4
        msg.value.return_value = json.dumps(event()).encode(); ingest.return_value = {'accepted': 0, 'duplicates': 1}
        for offsets in (None, [], [SimpleNamespace(error='failed', topic='lab.in', partition=0, offset=5)], [SimpleNamespace(error=None, topic='lab.in', partition=0, offset=4)]):
            consumer.commit.return_value = offsets
            with self.assertRaises(RuntimeError): process_message(consumer,msg,{'lab.in':UID},resolve,ingest)

    def test_producer_no_partial_validation(self):
        client = KafkaClient.__new__(KafkaClient); client.topic = 'lab.in'; client.producer = Mock()
        with self.assertRaises((ValueError,KeyError)): client.send('events',[event(),{}])
        client.producer.produce.assert_not_called()

    def test_producer_acknowledgements(self):
        client = KafkaClient.__new__(KafkaClient); client.topic = 'lab.in'; client.producer = Mock()
        client.producer.flush.return_value = 0
        msg = Mock()
        msg.topic.return_value = 'lab.in'
        msg.partition.return_value = 0
        msg.offset.return_value = 0
        client.producer.produce.side_effect = lambda *args, **kw: kw['callback'](None,msg)
        self.assertEqual(client.send('events',[event()]), {'accepted':1,'duplicates':0})
        for err, receipt in [('failed',None),(None,None)]:
            client.producer.produce.side_effect = lambda *args, **kw: kw['callback'](err,receipt)
            with self.assertRaises(RuntimeError): client.send('events',[event()])
        msg.offset.return_value = -1
        client.producer.produce.side_effect = lambda *args, **kw: kw['callback'](None,msg)
        with self.assertRaises(RuntimeError): client.send('events',[event()])
        msg.offset.return_value = 0
        msg.topic.return_value = 'wrong'
        with self.assertRaises(RuntimeError): client.send('events',[event()])
        msg.topic.return_value = 'lab.in'
        callbacks = []
        client.producer.produce.side_effect = lambda *args, **kw: callbacks.append(kw['callback'])
        def duplicate_callback(_timeout):
            callbacks[0](None,msg)
            callbacks[0](None,msg)
            return 0
        client.producer.flush.side_effect = duplicate_callback
        with self.assertRaises(RuntimeError): client.send('events',[event(),event()])
