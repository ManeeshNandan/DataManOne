"""Source integrity manifest, detached Ed25519 signatures and environment SBOM.
Signing keys are operator supplied; no release trust anchor is bundled.
"""
import argparse
import hashlib
import hmac
import importlib.metadata as metadata
import json
import os
from pathlib import Path
from datetime import datetime, timezone
import re
import uuid

VERSION = '1.0.0-rc.61'
MANIFEST = 'SOURCE_MANIFEST.json'
SKIP_DIRS = {'.git', '.venv', 'venv', '__pycache__', '.pytest_cache', 'staticfiles', 'reports'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def source_files(root):
    root = Path(root).resolve(strict=True)
    for directory, dirs, files in os.walk(root, followlinks=False):
        parent = Path(directory)
        for name in list(dirs):
            path = parent / name
            if name in SKIP_DIRS:
                dirs.remove(name)
            elif path.is_symlink():
                raise ValueError('Symlink in release tree')
        for name in files:
            path = parent / name
            relative = path.relative_to(root).as_posix()
            if relative in (MANIFEST, MANIFEST + '.sig'):
                continue
            if name.endswith(('.pyc', '.pyo')):
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError('Non-regular release file')
            lower = name.lower()
            if (lower == '.env' or lower.startswith('.env.') or lower.endswith(('.env', '.pem', '.key', '.p12', '.pfx', '.dump', '.log', '.zip', '.db', '.db-wal', '.db-shm', '.sqlite', '.sqlite-wal', '.sqlite-shm')) or '.sqlite3' in lower or lower in ('id_rsa', 'id_ed25519', 'credentials', 'credentials.json', 'service-account.json')):
                raise ValueError('Potential private/runtime file in source tree: ' + relative)
            yield relative, path


def manifest(root):
    return {'format': 1, 'product': 'DataManOne', 'version': VERSION,
            'files': {name: {'sha256': digest(path), 'bytes': path.stat().st_size}
                      for name, path in sorted(source_files(root))}}


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode('utf-8')


MAX_KEY_BYTES = 65536


def key_bytes(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected regular key file')
    with path.open('rb') as stream:
        raw = stream.read(MAX_KEY_BYTES + 1)
    if not 0 < len(raw) <= MAX_KEY_BYTES:
        raise ValueError('Invalid key length')
    return raw


def publisher_fingerprint(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError('Expected Ed25519 public key')
    return hashlib.sha256(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def check_fingerprint(key, expected=None):
    actual = publisher_fingerprint(key)
    if expected is not None:
        if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise ValueError('Expected lowercase SHA-256 publisher fingerprint')
        if not hmac.compare_digest(actual, expected):
            raise ValueError('Publisher key fingerprint mismatch')
    return actual


MAX_MANIFEST_BYTES = 2 * 1024 * 1024


def manifest_bytes(root):
    path = Path(root) / MANIFEST
    if path.is_symlink() or not path.is_file():
        raise ValueError('Invalid source manifest')
    with path.open('rb') as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    if not 0 < len(raw) <= MAX_MANIFEST_BYTES:
        raise ValueError('Invalid source manifest length')
    return raw


def check_manifest(root, raw):
    if raw != canonical(manifest(root)):
        raise ValueError('Source manifest mismatch: changed, added or missing files')


def verified_bytes(root):
    raw = manifest_bytes(root)
    check_manifest(root, raw)
    return raw


def verify(root, public_key=None, *, expected_fingerprint=None):
    root = Path(root)
    if expected_fingerprint is not None and public_key is None:
        raise ValueError('Publisher fingerprint requires a public key')
    raw = manifest_bytes(root)
    if public_key is not None:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        key = load_pem_public_key(key_bytes(public_key))
        check_fingerprint(key, expected_fingerprint)
        signature = root / (MANIFEST + '.sig')
        if signature.is_symlink() or not signature.is_file() or signature.stat().st_size != 64:
            raise ValueError('Invalid detached signature file')
        with signature.open('rb') as stream:
            signed = stream.read(65)
        if len(signed) != 64:
            raise ValueError('Invalid detached signature file')
        key.verify(signed, raw)
    # Authenticate the manifest before the source walk. Compare the exact
    # authenticated snapshot, never a second manifest read.
    check_manifest(root, raw)
    return True


def sign(root, private_key, password=None, *, expected_fingerprint=None):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    root = Path(root)
    raw = verified_bytes(root)
    private_key = Path(private_key)
    if private_key.is_symlink() or not private_key.is_file() or root.resolve() in private_key.resolve().parents:
        raise ValueError('Signing key must be a regular file outside the source tree')
    if os.name == 'posix' and (private_key.stat().st_mode & 0o077 or private_key.stat().st_uid != os.geteuid()):
        raise ValueError('Signing key must be owner-private')
    key = load_pem_private_key(key_bytes(private_key), password=password)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Expected Ed25519 private key')
    check_fingerprint(key.public_key(), expected_fingerprint)
    if verified_bytes(root) != raw:
        raise ValueError('Source manifest changed during signing')
    # Sign the exact verified snapshot, never a new unverified manifest read.
    signature = key.sign(raw)
    target = root / (MANIFEST + '.sig')
    with target.open('xb') as stream:
        stream.write(signature)


def environment_sbom(distributions=None):
    """CycloneDX 1.5 installed-environment inventory, not dependency graph."""
    components = {}
    for dist in metadata.distributions() if distributions is None else distributions:
        name = dist.metadata.get('Name')
        version = dist.version
        if not name or not version:
            continue
        normalized = re.sub(r'[-_.]+', '-', name).lower()
        key = (normalized, version)
        from urllib.parse import quote
        purl = f'pkg:pypi/{quote(normalized, safe="-")}@{quote(version, safe=".-+")}'
        components[key] = {'type': 'library', 'name': name, 'version': version, 'purl': purl, 'bom-ref': purl}
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
            'version': 1, 'metadata': {'timestamp': datetime.now(timezone.utc).isoformat(),
                'component': {'type': 'application', 'name': 'DataManOne', 'version': VERSION},
                'properties': [{'name': 'datamanone:scope', 'value': 'All installed Python distributions in current interpreter; no dependency graph or OS packages'}]},
            'components': [components[key] for key in sorted(components)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('manifest')
    check = sub.add_parser('verify'); check.add_argument('--public-key'); check.add_argument('--publisher-sha256')
    signer = sub.add_parser('sign'); signer.add_argument('--private-key', required=True); signer.add_argument('--encrypted', action='store_true'); signer.add_argument('--publisher-sha256')
    sbom = sub.add_parser('sbom'); sbom.add_argument('--out', required=True)
    args = parser.parse_args()
    root = Path(args.root)
    if args.command == 'manifest':
        if (root / (MANIFEST + '.sig')).exists():
            parser.error('Remove the old signature explicitly before regenerating a manifest')
        (root / MANIFEST).write_bytes(canonical(manifest(root)))
    elif args.command == 'verify':
        verify(root, args.public_key, expected_fingerprint=args.publisher_sha256)
        print('Signature and source hashes verified.' if args.public_key else 'Source hashes verified; publisher identity NOT authenticated.')
    elif args.command == 'sign':
        import getpass
        sign(root, args.private_key, getpass.getpass('Signing key password: ').encode() if args.encrypted else None, expected_fingerprint=args.publisher_sha256)
    else:
        with Path(args.out).open('xb') as stream:
            stream.write(canonical(environment_sbom()))

if __name__ == '__main__':
    main()
