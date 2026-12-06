import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from operations import release
from operations.production_gate import integrity_gate


class PublisherPinTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base/'source'
        self.root.mkdir()
        (self.root/'README.md').write_text('synthetic')
        self.manifest = self.root/release.MANIFEST
        self.manifest.write_bytes(release.canonical(release.manifest(self.root)))
        self.key = Ed25519PrivateKey.generate()
        self.private = self.base/'private.key'
        self.private.write_bytes(self.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        self.private.chmod(0o600)
        self.public = self.base/'public.pem'
        self.public.write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.pin = hashlib.sha256(self.key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        self.signature = self.root/(release.MANIFEST+'.sig')

    def test_pin_roundtrip_and_production_gate(self):
        release.sign(self.root,self.private,expected_fingerprint=self.pin)
        self.assertTrue(release.verify(self.root,self.public,expected_fingerprint=self.pin))
        self.assertEqual(integrity_gate(self.root,self.public,expected_fingerprint=self.pin)['status'],'passed')
        self.assertEqual(integrity_gate(self.root,self.public,expected_fingerprint='0'*64)['status'],'failed')
        for invalid in ('0'*64,self.pin.upper(),'invalid',True):
            with self.assertRaises(ValueError):
                release.verify(self.root,self.public,expected_fingerprint=invalid)
        with self.assertRaises(ValueError):
            release.verify(self.root,expected_fingerprint=self.pin)

    def test_wrong_signing_pin_leaves_no_signature(self):
        with self.assertRaises(ValueError):
            release.sign(self.root,self.private,expected_fingerprint='0'*64)
        self.assertFalse(self.signature.exists())

    def test_manifest_change_during_key_load_rejected(self):
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        def mutate(raw,password):
            key=load_pem_private_key(raw,password=password)
            (self.root/'README.md').write_text('changed')
            self.manifest.write_bytes(release.canonical(release.manifest(self.root)))
            return key
        with patch('cryptography.hazmat.primitives.serialization.load_pem_private_key',side_effect=mutate):
            with self.assertRaisesRegex(ValueError,'changed during signing'):
                release.sign(self.root,self.private)
        self.assertFalse(self.signature.exists())

    def test_bounded_key_input(self):
        self.private.write_bytes(b'x'*(release.MAX_KEY_BYTES+1))
        with self.assertRaises(ValueError):
            release.sign(self.root,self.private)
        self.assertFalse(self.signature.exists())
