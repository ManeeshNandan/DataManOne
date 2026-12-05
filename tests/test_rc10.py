import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cryptography.fernet import Fernet
from governance.mfa_provisioning import new_secret, pending_token, enrollment_token, write_private
from operations.security_review import source_checks, scanner


class RC10Tests(unittest.TestCase):
    def test_pending_legacy_not_accepted(self):
        self.assertIsNone(enrollment_token('legacy-token',False))
        self.assertEqual(enrollment_token('legacy-token',True),'legacy-token')

    def test_provisioned_secret_roundtrip(self):
        f=Fernet(Fernet.generate_key());secret=new_secret()
        self.assertEqual(len(secret),32)
        self.assertEqual(f.decrypt(enrollment_token(pending_token(f,secret),False).encode()).decode(),secret)

    def test_invalid_token(self):
        for value in ('','oob-v1:',None,12):
            self.assertIsNone(enrollment_token(value,False))

    @unittest.skipUnless(os.name=='posix','POSIX permissions')
    def test_private_secret_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'secret';s=new_secret();write_private(p,s)
            self.assertEqual(p.read_text(),s+'\n');self.assertEqual(p.stat().st_mode & 0o777,0o600)
            with self.assertRaises(FileExistsError):write_private(p,new_secret())
            self.assertEqual(p.read_text(),s+'\n')

    @unittest.skipUnless(os.name=='posix','POSIX permissions')
    def test_public_directory_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d,0o755)
            with self.assertRaises(ValueError):write_private(Path(d)/'secret',new_secret())

    @unittest.skipUnless(os.name=='posix','POSIX permissions')
    def test_symlink_output_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'secret';target=Path(d)/'target';target.write_text('original');p.symlink_to(target)
            with self.assertRaises(FileExistsError):write_private(p,new_secret())
            self.assertEqual(target.read_text(),'original')

    def test_source_heuristics(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'app.py').write_text('eval(x)\nsubprocess.run(x,shell=True)\nrequests.get(x,verify=False)\nssl._create_unverified_context()\npickle.loads(x)\n')
            result=source_checks(p);self.assertEqual(result['status'],'findings');self.assertEqual(len(result['findings']),5)

    def test_source_scope(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'tests').mkdir();(p/'tests'/'test.py').write_text('eval(x)');(p/'app.py').write_text('print(x)')
            result=source_checks(p);self.assertEqual(result['status'],'passed');self.assertEqual(result['files'],1)

    def test_missing_scanner_is_blocked(self):
        with patch('operations.security_review.importlib.util.find_spec',return_value=None):
            self.assertEqual(scanner('bandit',[],'.',{},10)['status'],'blocked')

    def test_nonzero_scanner_requires_review(self):
        with patch('operations.security_review.importlib.util.find_spec',return_value=True),patch('operations.security_review.subprocess.run') as run:
            run.return_value.returncode=1
            self.assertEqual(scanner('bandit',[],'.',{},10)['status'],'review_required')
