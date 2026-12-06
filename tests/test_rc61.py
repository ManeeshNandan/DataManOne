import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from operations import release


class SignatureOrderTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        self.root=base/'source'
        self.root.mkdir()
        self.file=self.root/'file.txt'
        self.file.write_text('original')
        self.path=self.root/release.MANIFEST
        self.path.write_bytes(release.canonical(release.manifest(self.root)))
        self.key=Ed25519PrivateKey.generate()
        private=base/'private.key'
        private.write_bytes(self.key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()))
        private.chmod(0o600)
        self.public=base/'public.pem'
        self.public.write_bytes(self.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
        self.pin=release.publisher_fingerprint(self.key.public_key())
        release.sign(self.root,private,expected_fingerprint=self.pin)

    def test_modified_manifest_signature_fails_before_source_walk(self):
        self.path.write_bytes(b'{}')
        with patch('operations.release.manifest',side_effect=AssertionError('unexpected source walk')):
            with self.assertRaises(InvalidSignature):
                release.verify(self.root,self.public,expected_fingerprint=self.pin)

    def test_wrong_pin_fails_before_source_walk(self):
        with patch('operations.release.manifest',side_effect=AssertionError('unexpected source walk')):
            with self.assertRaisesRegex(ValueError,'fingerprint mismatch'):
                release.verify(self.root,self.public,expected_fingerprint='0'*64)

    def test_authenticated_manifest_still_requires_exact_source(self):
        self.file.write_text('changed')
        with self.assertRaisesRegex(ValueError,'Source manifest mismatch'):
            release.verify(self.root,self.public,expected_fingerprint=self.pin)

    def test_verified_snapshot_read_once(self):
        with patch('operations.release.manifest_bytes',wraps=release.manifest_bytes) as read:
            self.assertTrue(release.verify(self.root,self.public,expected_fingerprint=self.pin))
            read.assert_called_once_with(self.root)

    def test_manifest_size_bound_before_source_walk(self):
        for raw in (b'',b'x'*(release.MAX_MANIFEST_BYTES+1)):
            self.path.write_bytes(raw)
            with patch('operations.release.manifest',side_effect=AssertionError('unexpected source walk')):
                with self.assertRaisesRegex(ValueError,'manifest length'):
                    release.verify(self.root,self.public)
