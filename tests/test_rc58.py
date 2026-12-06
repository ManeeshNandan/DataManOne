import ssl
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from ci.certificate_lifecycle import INVALID, window, check_invalid_clients
from operations.ci_report_contract import CONNECTORS, fields


class CertificateLifecycleTests(unittest.TestCase):
    def test_validity_windows(self):
        now=datetime.now(timezone.utc)
        self.assertLess(window('writer-expired',now)[1],now)
        self.assertGreater(window('writer-future',now)[0],now)
        start,end=window('writer-foreign',now)
        self.assertLess(start,now)
        self.assertGreater(end,now)
        with self.assertRaises(ValueError):
            window('writer-next',now)

    @patch('ci.certificate_lifecycle.validate_fixtures')
    def test_each_broker_requires_certificate_alert_and_two_controls(self,validate):
        def probe(root,port,identity):
            if identity=='writer-next':
                return ('dmo-external'+str(port-19500),)
            self.assertIn(identity,INVALID)
            exc=ssl.SSLError('certificate alert')
            exc.reason='SSLV3_ALERT_CERTIFICATE_UNKNOWN'
            raise exc
        handshake=Mock(side_effect=probe)
        check_invalid_clients(Path('/synthetic'),(19501,19502,19503),handshake)
        self.assertEqual(handshake.call_count,27)
        validate.assert_called_once()

    @patch('ci.certificate_lifecycle.validate_fixtures')
    def test_wrong_failure_cannot_count_as_denial(self,validate):
        for exc in (TimeoutError(),ConnectionRefusedError(),ssl.SSLCertVerificationError('server'),
                    ssl.SSLError('unrelated')):
            handshake=Mock(side_effect=[('dmo-external1',),exc])
            with self.assertRaises(type(exc)):
                check_invalid_clients(Path('/synthetic'),(19501,),handshake)
        handshake=Mock(return_value=('dmo-external1',))
        with self.assertRaises(RuntimeError):
            check_invalid_clients(Path('/synthetic'),(19501,),handshake)

    def test_evidence_requires_all_negative_cases(self):
        _,expected=CONNECTORS['kafka-secure-evidence']
        self.assertEqual(expected['invalid_client_endpoints_checked'],3)
        for field in ('expired_client_denied','future_client_denied','foreign_same_principal_denied',
                      'valid_writer_after_invalid_clients'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{field:False}),expected)
