import os
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from operations import release, upgrade_plan
from ci.signature_probe import exercise


class SignatureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'source'
        self.root.mkdir()
        (self.root / 'README.md').write_text('synthetic')
        (self.root / release.MANIFEST).write_bytes(release.canonical(release.manifest(self.root)))
        key = Ed25519PrivateKey.generate()
        self.private = self.base / 'private.key'
        self.private.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        self.private.chmod(0o600)
        self.public = self.base / 'public.pem'
        self.public.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))

    def test_disposable_signature_roundtrip(self):
        report = exercise(self.root)
        self.assertEqual(report['status'], 'passed')
        self.assertFalse(report['publisher_authenticated'])
        self.assertFalse((self.root / (release.MANIFEST + '.sig')).exists())

    @unittest.skipUnless(os.name == 'posix', 'POSIX key mode')
    def test_publicly_readable_private_key_rejected(self):
        self.private.chmod(0o644)
        with self.assertRaises(ValueError): release.sign(self.root, self.private)

    def test_signature_size_rejected(self):
        release.sign(self.root, self.private)
        (self.root / (release.MANIFEST + '.sig')).write_bytes(b'x')
        with self.assertRaises(ValueError): release.verify(self.root, self.public)

    def test_signature_symlink_rejected(self):
        release.sign(self.root, self.private)
        path = self.root / (release.MANIFEST + '.sig')
        target = self.base / 'signature.bin'
        path.rename(target)
        path.symlink_to(target)
        with self.assertRaises(ValueError): release.verify(self.root, self.public)

    def test_lock_change_blocks_same_schema_switch(self):
        old = self.base / 'old'
        old.mkdir()
        for root, version, version_lock in [(old, '1.0.0-rc.18', 'a==1'), (self.root, '1.0.0-rc.19', 'a==2')]:
            (root / 'locks').mkdir()
            (root / 'locks/native.txt').write_text(version_lock)
            (root / release.MANIFEST).write_bytes(release.canonical({**release.manifest(root), 'version': version}))
        self.assertIn('locks/native.txt', upgrade_plan.compatibility(old, self.root)['changed_contract_files'])
