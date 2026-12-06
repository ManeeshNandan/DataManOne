"""Regression tests for restricted OIDC transport and response parsing."""
import json
import unittest
from unittest.mock import MagicMock, patch
from governance.oidc import exchange, https_url, token_response


class OIDCTransportTests(unittest.TestCase):
    def test_valid_response(self):
        self.assertEqual(token_response(b'{"id_token":"a.b.c","access_token":"unused"}'), 'a.b.c')

    def test_reject_ambiguous_response(self):
        invalid = [
            b'{"id_token":"a","id_token":"b"}', b'{"id_token":null}',
            b'{"id_token":42}', b'[]', b'{"id_token":"a","error":"denied"}',
            b'{"id_token":"a","expires_in":NaN}', b'{"id_token":"a b"}',
            b'{"id_token":"a","nested":{"x":1,"x":2}}', b'\xff',
            json.dumps({'id_token': 'a' * 65537}).encode(),
            b' ' * 262145,
        ]
        for raw in invalid:
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                token_response(raw)

    def test_fixed_https_endpoint(self):
        self.assertEqual(https_url('https://id.example.test/token'), 'https://id.example.test/token')
        for url in ('http://id.example.test', 'https://u:p@id.example.test',
                    'https://id.example.test/?x=1', 'https://id.example.test/#x',
                    'https://id.example.test:0', 'https://id.example.test:65536',
                    ' https://id.example.test', 'https://id.example.test/\n',
                    'https://id.example.test\\other'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                https_url(url)

    def test_exchange_disables_ambient_proxy(self):
        env = {'DMO_OIDC_CLIENT_ID': 'lab-client',
               'DMO_OIDC_CLIENT_SECRET': 'lab-fixture',
               'DMO_OIDC_TOKEN_URL': 'https://id.example.test/token',
               'DMO_OIDC_REDIRECT_URI': 'https://portal.example.test/callback'}
        with patch.dict('os.environ', env, clear=True), patch('governance.oidc.ProxyHandler') as proxy, patch('governance.oidc.build_opener') as opener:
            response = MagicMock()
            response.read.return_value = b'{"id_token":"a.b.c"}'
            opener.return_value.open.return_value.__enter__.return_value = response
            self.assertEqual(exchange('lab-code', 'lab-verifier'), 'a.b.c')
            proxy.assert_called_once_with({})
            response.read.assert_called_once_with(262145)
            self.assertEqual(opener.return_value.open.call_args.kwargs['timeout'], 10)
