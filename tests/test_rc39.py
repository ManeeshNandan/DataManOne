"""Mocked broker acknowledgement contract, without an external Kafka service."""
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from enterprise.sinks import kafka


class OutboundKafkaTests(unittest.TestCase):
    def test_ack_contract(self):
        topic='audit.test'
        env={'DMO_KAFKA_BROKERS':'broker.test:9093','DMO_KAFKA_CA':'ca.pem',
             'DMO_KAFKA_CERT':'client.pem','DMO_KAFKA_KEY':'client.key','DMO_KAFKA_TOPIC':topic}
        msg=Mock()
        msg.topic.return_value=topic
        msg.partition.return_value=0
        msg.offset.return_value=1
        producer=Mock()
        factory=Mock(return_value=producer)
        def send(callbacks,remaining):
            producer.flush.return_value=remaining
            def produce(*args,**kwargs):
                for err,record in callbacks:kwargs['callback'](err,record)
            producer.produce.side_effect=produce
            kafka({'event_id':'asset:event'})
        with patch.dict(sys.modules,{'confluent_kafka':SimpleNamespace(Producer=factory)}), patch.dict('os.environ',env):
            send([(None,msg)],0)
            config=factory.call_args.args[0]
            self.assertEqual(config['acks'],'all')
            self.assertIs(config['enable.ssl.certificate.verification'],True)
            self.assertEqual(config['ssl.endpoint.identification.algorithm'],'https')
            for callbacks,remaining in (([],0), ([(None,None)],0), ([(Exception('rejected'),msg)],0),
                                        ([(None,msg)],1), ([(None,msg),(None,msg)],0)):
                with self.subTest(callbacks=len(callbacks),remaining=remaining),self.assertRaises(RuntimeError):
                    send(callbacks,remaining)
            msg.offset.return_value=-1
            with self.assertRaises(RuntimeError):send([(None,msg)],0)
            msg.offset.return_value=1
            msg.topic.return_value='other'
            with self.assertRaises(RuntimeError):send([(None,msg)],0)
