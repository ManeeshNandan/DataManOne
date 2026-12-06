import ssl
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ci.kafka_secure_probe import acl_rules, expect_tls_denial, TOPIC, GROUP


class SecureProbeRegressionTests(unittest.TestCase):
    def test_topic_only_acl_api(self):
        # Model the actual confluent-kafka ResourceType, which has no CLUSTER.
        binding=Mock(side_effect=lambda *args:args)
        admin=SimpleNamespace(AclBinding=binding,
            ResourceType=SimpleNamespace(TOPIC=2,GROUP=3),
            ResourcePatternType=SimpleNamespace(LITERAL=3),
            AclOperation=SimpleNamespace(WRITE=4,READ=3),
            AclPermissionType=SimpleNamespace(ALLOW=3))
        with patch.dict(sys.modules,{'confluent_kafka':SimpleNamespace(admin=admin),
                                     'confluent_kafka.admin':admin}):
            rules=acl_rules()
        self.assertEqual(len(rules),3)
        self.assertEqual([(r[0],r[1],r[3],r[5]) for r in rules],
                         [(2,TOPIC,'User:CN=dmo-writer',4),
                          (2,TOPIC,'User:CN=dmo-reader',3),
                          (3,GROUP,'User:CN=dmo-reader',3)])

    def test_outage_not_tls_denial(self):
        for error in (ConnectionRefusedError(),TimeoutError(),ssl.SSLError('unrelated')):
            with patch('ci.kafka_secure_probe.handshake',side_effect=[None,error]):
                with self.assertRaises(type(error)):
                    expect_tls_denial(Path('/synthetic'),19501,'wrong_ca')

    def test_expected_certificate_failure_needs_two_positive_controls(self):
        error=ssl.SSLCertVerificationError('untrusted')
        error.verify_code=20
        with patch('ci.kafka_secure_probe.handshake',side_effect=[None,error,None]) as check:
            expect_tls_denial(Path('/synthetic'),19501,'wrong_ca')
            self.assertEqual(check.call_count,3)
        with patch('ci.kafka_secure_probe.handshake',side_effect=[None,error,ConnectionRefusedError()]):
            with self.assertRaises(ConnectionRefusedError):
                expect_tls_denial(Path('/synthetic'),19501,'wrong_ca')
        with patch('ci.kafka_secure_probe.handshake',return_value=None):
            with self.assertRaises(RuntimeError):
                expect_tls_denial(Path('/synthetic'),19501,'wrong_ca')

    def test_wrong_certificate_error_not_accepted(self):
        error=ssl.SSLCertVerificationError('wrong host')
        error.verify_code=62
        with patch('ci.kafka_secure_probe.handshake',side_effect=[None,error]):
            with self.assertRaises(ssl.SSLCertVerificationError):
                expect_tls_denial(Path('/synthetic'),19501,'wrong_ca')
