import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from agent.kafka_client import KafkaClient, KafkaDeliveryError
from ci.kafka_secure_probe import acl_metadata_ready, TOPIC, OTHER, event


class KafkaReadinessTests(unittest.TestCase):
    def test_failure_preserves_numeric_code_not_private_message(self):
        client=KafkaClient.__new__(KafkaClient)
        client.topic=TOPIC
        client.producer=Mock()
        client.producer.flush.return_value=0
        error=Mock()
        error.code.return_value=29
        error.__str__=Mock(return_value='private-broker-details')
        client.producer.produce.side_effect=lambda *args,**kw: kw['callback'](error,None)
        with self.assertRaises(KafkaDeliveryError) as exc:
            client.send('events',[event(0)])
        self.assertEqual(exc.exception.codes,(29,))
        self.assertEqual(exc.exception.unconfirmed,1)
        self.assertEqual(exc.exception.pending,0)
        self.assertNotIn('private-broker-details',str(exc.exception))

    def test_missing_callback_is_not_topic_denial(self):
        client=KafkaClient.__new__(KafkaClient)
        client.topic=TOPIC
        client.producer=Mock()
        client.producer.flush.return_value=1
        with self.assertRaises(KafkaDeliveryError) as exc:
            client.send('events',[event(0)])
        self.assertEqual(exc.exception.codes,())
        self.assertEqual(exc.exception.pending,1)
        self.assertEqual(exc.exception.unconfirmed,1)

    def test_metadata_requires_positive_and_explicit_negative(self):
        allowed=SimpleNamespace(error=None,partitions={0:SimpleNamespace(error=None,leader=1,isrs=[1,2,3])})
        denied=SimpleNamespace(error=Mock())
        denied.error.code.return_value=29
        def factory(config):
            self.assertEqual(config['bootstrap.servers'],'127.0.0.1:19501')
            admin=Mock()
            admin.list_topics.side_effect=lambda topic,**kw:SimpleNamespace(topics={topic:allowed if topic==TOPIC else denied})
            return admin
        self.assertTrue(acl_metadata_ready(Path('/synthetic'),19501,'writer',factory,29))
        denied.error.code.return_value=3
        self.assertFalse(acl_metadata_ready(Path('/synthetic'),19501,'writer',factory,29))
        denied.error.code.return_value=29
        allowed.partitions[0].isrs=[1]
        self.assertFalse(acl_metadata_ready(Path('/synthetic'),19501,'writer',factory,29))
