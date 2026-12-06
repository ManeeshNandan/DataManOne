import ssl
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ci.tls_errors import peer_certificate_alert, local_verification_error
from ci.certificate_lifecycle import check_invalid_clients, CERTIFICATE_ALERTS
from ci.kafka_secure_probe import expect_tls_denial


class TLSMetadataRegressionTests(unittest.TestCase):
    def test_peer_alert_needs_exact_structured_reason(self):
        error=ssl.SSLError('SSLV3_ALERT_CERTIFICATE_EXPIRED')
        self.assertFalse(peer_certificate_alert(error,CERTIFICATE_ALERTS))
        for value in (None,[],True,123,'sslV3_alert_certificate_expired','unrelated'):
            error.reason=value
            self.assertFalse(peer_certificate_alert(error,CERTIFICATE_ALERTS))
        error.reason='SSLV3_ALERT_CERTIFICATE_EXPIRED'
        self.assertTrue(peer_certificate_alert(error,CERTIFICATE_ALERTS))
        local=ssl.SSLCertVerificationError('local failure')
        local.reason=error.reason
        self.assertFalse(peer_certificate_alert(local,CERTIFICATE_ALERTS))

    def test_verification_code_requires_int_and_right_exception(self):
        error=ssl.SSLCertVerificationError('verification failed')
        self.assertFalse(local_verification_error(error,(20,)))
        for value in (None,True,'20',20.0,[],62):
            error.verify_code=value
            self.assertFalse(local_verification_error(error,(20,)))
        error.verify_code=20
        self.assertTrue(local_verification_error(error,(20,)))
        other=ssl.SSLError('other')
        other.verify_code=20
        self.assertFalse(local_verification_error(other,(20,)))

    @patch('ci.certificate_lifecycle.validate_fixtures')
    def test_invalid_client_rethrows_original_error(self,validate):
        for reason in (None,[],True,'unrelated'):
            error=ssl.SSLError('certificate text is not evidence')
            if reason is not None:
                error.reason=reason
            probe=Mock(side_effect=[('dmo-external1',),error])
            with self.assertRaises(ssl.SSLError) as caught:
                check_invalid_clients(Path('/synthetic'),(19501,),probe)
            self.assertIs(caught.exception,error)
            self.assertEqual(probe.call_count,2)

    def test_prior_probes_rethrow_original_missing_metadata(self):
        for reason,error in (
                ('missing_client',ssl.SSLError('unrelated')),
                ('foreign_client',ssl.SSLError('unrelated')),
                ('wrong_ca',ssl.SSLCertVerificationError('missing code')),
                ('wrong_hostname',ssl.SSLCertVerificationError('missing code'))):
            with patch('ci.kafka_secure_probe.handshake',side_effect=[None,error]):
                with self.assertRaises(type(error)) as caught:
                    expect_tls_denial(Path('/synthetic'),19501,reason)
                self.assertIs(caught.exception,error)
