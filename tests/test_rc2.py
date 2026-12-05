import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime, timezone
from engine.metadata import inventory_payload
from engine.events import normalize
from governance.logic import check_snapshot
from governance.session_security import verified, mark_verified, clear_on_login
from operations.privacy import protect
from operations.release import manifest
from operations.validate_release import lab_environment

class RC2Tests(unittest.TestCase):
    def test_isolated_credentials(self):
        env = lab_environment({'PATH':'x','AWS_ACCESS_KEY_ID':'secret','AZURE_CLIENT_SECRET':'secret','GOOGLE_APPLICATION_CREDENTIALS':'secret','DATABASE_URL':'secret','HTTPS_PROXY':'secret','SSH_AUTH_SOCK':'secret','HOME':'private','DMO_SECRET_KEY':'secret'},'/tmp/lab')
        self.assertNotIn('secret',env.values())
        self.assertEqual(env['HOME'],'/tmp/lab')
        self.assertEqual(env['TMPDIR'],'/tmp/lab')
        self.assertEqual(env['AWS_EC2_METADATA_DISABLED'],'true')
        self.assertEqual(env['PATH'],'x')

    def test_reauth_clears_mfa(self):
        session={};mark_verified(session,12,now=1000)
        self.assertTrue(verified(session,12,1001));clear_on_login(None,SimpleNamespace(session=session),None)
        self.assertFalse(verified(session,12,1001));self.assertEqual(session,{})

    def test_mfa_expiry_and_account_binding(self):
        session={};mark_verified(session,12,now=1000)
        self.assertFalse(verified(session,13,1001));self.assertFalse(verified(session,12,4600));self.assertFalse(verified(session,12,999))
        self.assertFalse(verified({'dmo_mfa_user':'12'},12,1001))
        self.assertFalse(verified({'dmo_mfa_user':'12','dmo_mfa_at':True},12,1))

    def test_headers_on_error(self):
        res=protect({'Cache-Control':'public','X-Frame-Options':'SAMEORIGIN'})
        self.assertEqual(res['X-Frame-Options'],'DENY');self.assertIn('no-store',res['Cache-Control']);self.assertIn("frame-ancestors 'none'",res['Content-Security-Policy']);self.assertEqual(res['X-Content-Type-Options'],'nosniff')

    def test_inventory_valid(self):
        self.assertEqual(inventory_payload({'database':'lab','columns':[{'table':'t','column':'id'}],'settings':{'ssl':'on'}})[0],'lab')

    def test_invalid_inventory_text(self):
        for value in ('bad\x00','bad\x7f','bad\ud800'):
            with self.subTest(value=repr(value)),self.assertRaises(ValueError):inventory_payload({'database':value})

    def test_duplicate_inventory(self):
        row={'table':'t','column':'id'}
        with self.assertRaises(ValueError):inventory_payload({'columns':[row,row]})

    def test_inventory_settings(self):
        for settings in ({'ssl':'on\x00'},{'unknown':'test'},{'ssl':True}):
            with self.assertRaises(ValueError):inventory_payload({'settings':settings})

    def test_snapshot_database_and_row_validation(self):
        good={'database':'lab','kind':'settings','captured_at':'2026-01-01T00:00:00Z','complete':True,'records':[['ssl','on']]}
        self.assertEqual(check_snapshot(good)['records'],[['ssl','on']])
        for bad in ({**good,'database':'lab\x00'},{**good,'records':[['ssl','on\x7f']]},{**good,'records':[['ssl','\ud800']]}):
            with self.assertRaises(ValueError):check_snapshot(bad)

    def test_scoped_ipv6_rejected(self):
        with self.assertRaises(ValueError):normalize({'source_id':'00000000-0000-4000-8000-000000000001','occurred_at':'2026-01-01T00:00:00Z','client_ip':'fe80::1%eth0'})

    def test_secret_file_variants(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name in ('.env.production','production.env','spool.db','PRIVATE.PEM','id_ed25519','credentials.json'):
                p=root/name;p.touch()
                with self.subTest(name=name),self.assertRaises(ValueError):manifest(root)
                p.unlink()
