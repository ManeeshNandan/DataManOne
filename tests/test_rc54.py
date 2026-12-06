import ssl
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.kafka_secure_probe import internal_tls_checks, expect_tls_denial
from operations.ci_report_contract import CONNECTORS, fields


class InternalTLSContractTests(unittest.TestCase):
    def test_all_internal_endpoints_and_distinct_peer(self):
        def peer(root,port,**kwargs):
            node=port%100
            self.assertNotEqual(kwargs['identity'],'node'+str(node))
            self.assertEqual(kwargs['ca'],'internal-ca.pem')
            return ('dmo-node'+str(node),)
        with patch('ci.kafka_secure_probe.handshake',side_effect=peer) as positive:
            with patch('ci.kafka_secure_probe.expect_tls_denial') as negative:
                internal_tls_checks(Path('/synthetic'),(1,2,3))
                self.assertEqual(positive.call_count,6)
                self.assertEqual(negative.call_count,24)
                self.assertEqual({call.args[1] for call in negative.call_args_list},
                                 {19301,19302,19303,19401,19402,19403})

    def test_wrong_node_identity_rejected(self):
        with patch('ci.kafka_secure_probe.handshake',return_value=('dmo-external1',)):
            with self.assertRaises(RuntimeError):
                internal_tls_checks(Path('/synthetic'),(1,2,3))

    def test_foreign_client_failure_requires_certificate_alert(self):
        error=ssl.SSLError('certificate unknown')
        error.reason='SSLV3_ALERT_CERTIFICATE_UNKNOWN'
        with patch('ci.kafka_secure_probe.handshake',side_effect=[None,error,None]) as probe:
            expect_tls_denial(Path('/synthetic'),19301,'foreign_client',identity='node2',ca='internal-ca.pem')
            self.assertEqual(probe.call_args_list[1].kwargs,{'identity':'writer','ca':'internal-ca.pem'})
        with patch('ci.kafka_secure_probe.handshake',side_effect=[None,TimeoutError()]):
            with self.assertRaises(TimeoutError):
                expect_tls_denial(Path('/synthetic'),19301,'foreign_client',identity='node2',ca='internal-ca.pem')

    def test_evidence_requires_internal_tls(self):
        _,expected=CONNECTORS['kafka-secure-evidence']
        self.assertEqual(expected['internal_endpoints_checked'],6)
        for name in ('controller_tls_qualified','internal_tls_during_failover','internal_tls_after_rejoin'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{name:False}),expected)
