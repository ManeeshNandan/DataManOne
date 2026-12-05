import unittest
from ci.portal_probe import csrf, Portal
from operations.native_evidence import validate
from test_rc20 import fixture, VERSION, COMMIT, MANIFEST


class PortalEvidenceTests(unittest.TestCase):
    def test_csrf_form_parser(self):
        value = 'A1' * 32
        body = ('<input name="other" value="ignore"><input value="' + value + '" name="csrfmiddlewaretoken">').encode()
        self.assertEqual(csrf(body), value)

    def test_missing_or_invalid_csrf_token_rejected(self):
        for body in (b'<form></form>', b'<input name="csrfmiddlewaretoken" value="short">'):
            with self.assertRaises(RuntimeError):
                csrf(body)

    def test_nonlocal_portal_path_rejected_without_network(self):
        portal = Portal.__new__(Portal)
        for path in ('//example.org/', 'https://example.org/', 'relative'):
            with self.assertRaises(ValueError):
                portal.request(path, 200)

    def test_authenticated_evidence_required(self):
        report = fixture()
        del report['authenticated_portal']
        self.assertFalse(validate(report, VERSION, MANIFEST, COMMIT, 19)['native_evidence_consistent'])

    def test_failed_or_nonboolean_security_check_rejected(self):
        for value in (False, 1, 'true'):
            report = fixture()
            report['authenticated_portal']['foreign_asset_denied'] = value
            self.assertIn('authenticated_portal.foreign_asset_denied', validate(report, VERSION, MANIFEST, COMMIT, 19)['failed_fields'])
