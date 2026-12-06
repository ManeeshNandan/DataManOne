import os
from pathlib import Path
import runpy
import secrets
import tempfile
import unittest
from unittest.mock import patch

from django.core.exceptions import ImproperlyConfigured
from operations.preflight import check, valid_origin


class StartupSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        ca = Path(self.tmp.name)/'ca.crt'
        ca.write_text('synthetic CA path fixture', encoding='ascii')
        self.env = {'DMO_DEBUG':'0','DMO_SECRET_KEY':secrets.token_urlsafe(64),
                    'DMO_ALLOWED_HOSTS':'portal.example.org',
                    'DMO_CSRF_ORIGINS':'https://portal.example.org',
                    'DMO_DB_HOST':'db.example.org','DMO_DB_PASSWORD':secrets.token_urlsafe(24),
                    'DMO_DB_SSLROOTCERT':str(ca)}

    def load(self, **changes):
        with patch.dict(os.environ, {**self.env, **changes}, clear=True):
            return runpy.run_module('config.settings', run_name='dmo_settings_test')

    def test_valid_production_settings(self):
        self.assertEqual(check(self.env), [])
        settings = self.load()
        self.assertFalse(settings['DEBUG'])
        self.assertTrue(settings['SESSION_COOKIE_SECURE'])
        self.assertEqual(settings['DATABASES']['default']['OPTIONS']['sslmode'],'verify-full')

    def test_startup_rejects_insecure_configuration(self):
        cases = [{'DMO_SECRET_KEY':'short'}, {'DMO_ALLOWED_HOSTS':'*'},
                 {'DMO_ALLOWED_HOSTS':''}, {'DMO_DB_SSLROOTCERT':'/nonexistent-dmo-ca'},
                 {'DMO_DB_SSLMODE':'require'}, {'DMO_DB_PASSWORD':''},
                 {'DMO_TRUST_PROXY':'true'}, {'DMO_DEBUG':'yes'},
                 {'DMO_LOCAL_MFA':'yes'}, {'DMO_CSRF_ORIGINS':'http://portal.example.org'},
                 {'DMO_SSO_ENABLED':'1'}, {'DMO_REQUIRE_AGENT_MTLS':'1'},
                 {'DMO_AGENT_CERT_MAP':'/unused/map.json'},
                 {'DMO_SSO_ENABLED':'1','DMO_TRUST_PROXY':'1','DMO_OIDC_ENABLED':'1'}]
        for changes in cases:
            with self.subTest(fields=tuple(changes)), self.assertRaises(ImproperlyConfigured) as exc:
                self.load(**changes)
            self.assertNotIn(self.env['DMO_SECRET_KEY'],str(exc.exception))
            self.assertNotIn(self.env['DMO_DB_PASSWORD'],str(exc.exception))

    def test_development_profile_remains_available(self):
        with patch.dict(os.environ, {'DMO_DEBUG':'1'}, clear=True):
            settings=runpy.run_module('config.settings',run_name='dmo_settings_test')
        self.assertTrue(settings['DEBUG'])
        self.assertEqual(settings['DATABASES']['default']['ENGINE'],'django.db.backends.sqlite3')

    def test_https_origin_contract(self):
        for value in ('https://portal.example.org','https://portal.example.org:8443','https://127.0.0.1'):
            self.assertTrue(valid_origin(value))
        for value in ('http://portal.example.org','https://*.example.org','https://portal.example.org/',
                      'https://user@portal.example.org','https://portal.example.org?','https://portal.example.org#',
                      'https://portal.example.org:0','https://portal.example.org:65536',
                      'https://portal.example.org\\@other.example.org','https://portal.example.org\n'):
            self.assertFalse(valid_origin(value))
