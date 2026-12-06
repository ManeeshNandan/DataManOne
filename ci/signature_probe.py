"""Exercise source signing with a disposable key, never a publisher trust anchor."""
import json
import sys
import tempfile
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from operations import release
from operations.native_install import copy_source


def exercise(root):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        source = base / 'source'
        copy_source(source, root)
        key = Ed25519PrivateKey.generate()
        private, public, wrong = (base / name for name in ('sign.key', 'public.pem', 'wrong.pem'))
        private.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        private.chmod(0o600)
        public.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        wrong.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        fingerprint = release.publisher_fingerprint(key.public_key())
        release.sign(source, private, expected_fingerprint=fingerprint)
        release.verify(source, public, expected_fingerprint=fingerprint)
        try:
            release.verify(source, public, expected_fingerprint='0'*64)
        except ValueError:
            pass
        else:
            raise RuntimeError('Wrong publisher fingerprint accepted')
        try:
            release.verify(source, wrong)
        except InvalidSignature:
            pass
        else:
            raise RuntimeError('Wrong signature key accepted')
        original = (source / release.MANIFEST).read_bytes()
        (source / release.MANIFEST).write_bytes(b'{}')
        try:
            release.verify(source, public, expected_fingerprint=fingerprint)
        except InvalidSignature:
            pass
        else:
            raise RuntimeError('Modified manifest signature accepted')
        (source / release.MANIFEST).write_bytes(original)
        (source / 'README.md').write_text('tampered synthetic copy')
        try:
            release.verify(source, public)
        except ValueError:
            pass
        else:
            raise RuntimeError('Tampered source accepted')
    return {'status': 'passed', 'version': release.VERSION, 'manifest_sha256': release.digest(Path(root) / release.MANIFEST),
            'ephemeral_signing_key': True, 'publisher_fingerprint_pin_checked': True,
            'wrong_fingerprint_rejected': True, 'modified_manifest_signature_rejected': True,
            'publisher_authenticated': False, 'production_approved': False}


if __name__ == '__main__':
    result = exercise(Path(__file__).resolve().parents[1])
    with Path(sys.argv[1]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
