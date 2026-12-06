import unittest
from pathlib import Path
from unittest.mock import patch
from ci.kafka_secure_probe import tls, event, TOPIC, OTHER
from operations.ci_evidence import CONTRACT
from operations.ci_report_contract import CONNECTORS, fields


class SecureKafkaContractTests(unittest.TestCase):
    def test_lab_client_tls_contract(self):
        config=tls(Path('/synthetic'), 'writer')
        self.assertEqual(config['security.protocol'],'SSL')
        self.assertIs(config['enable.ssl.certificate.verification'],True)
        self.assertEqual(config['ssl.endpoint.identification.algorithm'],'https')
        self.assertTrue(config['ssl.certificate.location'].endswith('/writer.pem'))
        self.assertNotIn('ssl.key.location',tls(Path('/synthetic'),None))
        self.assertNotEqual(TOPIC,OTHER)
        self.assertEqual(event(0)['source_id'],event(0)['source_id'])
        self.assertNotEqual(event(0)['source_id'],event(1)['source_id'])

    def test_secure_job_and_artifact_required(self):
        _,_,jobs,artifacts=CONTRACT['tests']
        self.assertIn('kafka-secure-integration',jobs)
        self.assertIn('kafka-secure-evidence',artifacts)
        self.assertEqual(len(jobs),13)
        self.assertEqual(len(artifacts),11)
        _,expected=CONNECTORS['kafka-secure-evidence']
        fields(expected,expected)
        for name in ('client_mtls','foreign_topic_write_denied','reader_write_denied','wrong_hostname_denied'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{name:False}),expected)
        for name in ('inter_broker_tls_qualified','controller_tls_qualified','foreign_client_ca_rejected'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{name:False}),expected)
        with self.assertRaises(ValueError):
            fields(dict(expected,cross_host_qualified=True),expected)
