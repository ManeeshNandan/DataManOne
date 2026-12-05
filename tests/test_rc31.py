import unittest
from engine.notification import mail_content, retry_minutes, transport_allowed
from operations.compatibility import UID


class NotificationContractTests(unittest.TestCase):
    def test_retry_bounded(self):
        self.assertEqual([retry_minutes(i) for i in (1, 2, 10, 11, 2147483647)], [2, 4, 1024, 1440, 1440])
        for value in (0, -1, True, 1.5):
            with self.assertRaises(ValueError): retry_minutes(value)

    def test_stable_message_reference(self):
        body, ref = mail_content(UID, 1, 2, 'high')
        self.assertEqual(mail_content(UID, 1, 2, 'high'), (body, ref))
        self.assertNotEqual(mail_content(UID, 1, 3, 'high')[1], ref)
        self.assertNotIn(UID, body)
        self.assertIn('Alert reference: 1', body)

    def test_invalid_content_rejected(self):
        for args in ((UID, 1, 2, 'high\nraw'), (UID, True, 2, 'high'), ('bad', 1, 2, 'high')):
            with self.assertRaises(ValueError): mail_content(*args)

    def test_tls_required(self):
        backend = 'django.core.mail.backends.smtp.EmailBackend'
        for debug in (True, False):
            self.assertTrue(transport_allowed(debug, backend, True, False))
            self.assertTrue(transport_allowed(debug, backend, False, True))
            self.assertFalse(transport_allowed(debug, backend, False, False))
            self.assertFalse(transport_allowed(debug, backend, True, True))
            self.assertFalse(transport_allowed(debug, backend, 1, False))

    def test_development_backend_restricted(self):
        backend = 'django.core.mail.backends.locmem.EmailBackend'
        self.assertTrue(transport_allowed(True, backend, False, False))
        self.assertFalse(transport_allowed(False, backend, True, False))
        self.assertFalse(transport_allowed(True, 'custom.backend', True, False))
