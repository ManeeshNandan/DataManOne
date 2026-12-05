import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from engine.strict_json import decode
from engine.events import normalize
from operations.privacy import NoStoreMiddleware
from operations.release import manifest, verify, canonical, sign, environment_sbom, MANIFEST
from operations.validate_release import lab_environment, run, STEPS
from operations.benchmark import benchmark


class InputTests(unittest.TestCase):
    def test_valid_json(self):
        self.assertEqual(decode(b'[{"x":1,"y":"ok"}]'), [{'x':1,'y':'ok'}])

    def test_duplicate_and_nonfinite(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}', b'{"x":"\\ud800"}', b'"\xff"'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):decode(raw)

    def test_limits(self):
        for raw, options in ((b'{}',{'max_bytes':1}), (b'[[[]]]',{'max_depth':1}), (b'[1,2,3]',{'max_nodes':3})):
            with self.assertRaises(ValueError):decode(raw,**options)

    def test_invalid_ip_and_unicode(self):
        event={'source_id':'00000000-0000-4000-8000-000000000001','occurred_at':'2026-01-01T00:00:00Z'}
        for field,value in [('client_ip',True),('db_user','\ud800'),('database','\x7f')]:
            with self.assertRaises(ValueError):normalize({**event,field:value})

    def test_no_store_even_for_existing_cache_headers(self):
        response = NoStoreMiddleware(lambda req: {'Cache-Control':'public,max-age=3600'})(None)
        self.assertIn('no-store',response['Cache-Control']);self.assertIn('private',response['Cache-Control'])


class ReleaseTests(unittest.TestCase):
    def test_manifest_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'one.py').write_text('one');(root/MANIFEST).write_bytes(canonical(manifest(root)))
            self.assertTrue(verify(root));(root/'extra').touch()
            with self.assertRaises(ValueError):verify(root)
            (root/'extra').unlink();(root/'one.py').write_text('two')
            with self.assertRaises(ValueError):verify(root)

    def test_private_file_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'server.env').touch()
            with self.assertRaises(ValueError):manifest(root)

    def test_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);root=base/'source';root.mkdir();(root/'file').write_text('safe');(root/MANIFEST).write_bytes(canonical(manifest(root)))
            key=Ed25519PrivateKey.generate();private=base/'private.key';public=base/'public.pem'
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
            sign(root,private);self.assertTrue(verify(root,public))
            (root/MANIFEST).write_bytes(b'{}')
            with self.assertRaises(InvalidSignature):verify(root,public)

    def test_sbom_installed_scope(self):
        dist=SimpleNamespace(metadata={'Name':'Example_Pkg'},version='1.2.3')
        data=environment_sbom([dist,dist]);self.assertEqual(len(data['components']),1)
        self.assertEqual(data['components'][0]['purl'],'pkg:pypi/example-pkg@1.2.3')
        self.assertEqual(data['bomFormat'],'CycloneDX')

    def test_lab_environment(self):
        env=lab_environment({'DMO_DB_HOST':'prod','DMO_DB_PASSWORD':'secret','DJANGO_SETTINGS_MODULE':'prod','PATH':'x'},'/tmp/example')
        self.assertNotIn('DMO_DB_HOST',env);self.assertNotIn('DMO_DB_PASSWORD',env);self.assertEqual(env['DMO_DEBUG'],'1');self.assertEqual(env['DJANGO_SETTINGS_MODULE'],'config.release_test_settings')

    def test_gate_failure_is_not_release_approval(self):
        with patch('operations.validate_release.subprocess.run',side_effect=[SimpleNamespace(returncode=0),SimpleNamespace(returncode=1)]):
            result=run('.')
        self.assertFalse(result['development_gates_passed']);self.assertFalse(result['production_approved']);self.assertEqual(result['gates'][-1]['status'],'not_run')

    def test_benchmark(self):
        self.assertEqual(benchmark(10)['events'],10)
        with self.assertRaises(ValueError):benchmark(0)
