"""Bounded, signed audit batches. Signer key must be separate from storage."""
import base64
import hashlib
import json
import re
from itertools import islice
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from engine.strict_json import decode

MAX_ARCHIVE = 100 * 1024 * 1024
MAX_RECORDS = 100000
HEX = re.compile(r'[0-9a-f]{64}\Z')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def validate_body(body):
    if not isinstance(body, dict) or set(body) != {'version', 'scope', 'previous', 'records'} or type(body['version']) is not int or body['version'] != 1:
        raise ValueError('Invalid archive body')
    if not isinstance(body['scope'], str) or not 1 <= len(body['scope']) <= 128 or not isinstance(body['previous'], str) or len(body['previous']) > 64:
        raise ValueError('Invalid archive scope or predecessor')
    if not isinstance(body['records'], list) or len(body['records']) > MAX_RECORDS or any(not isinstance(row, dict) for row in body['records']):
        raise ValueError('Invalid archive records')
    return body


def decode_archive(raw):
    return decode(raw, max_bytes=MAX_ARCHIVE, max_depth=12, max_nodes=4000000)


def load_archive(path):
    with Path(path).open('rb') as stream:
        return decode_archive(stream.read(MAX_ARCHIVE + 1))


def seal(rows, private_key, scope, previous=''):
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError('Ed25519 signing key required')
    body = validate_body({'version': 1, 'scope': scope, 'previous': previous, 'records': list(islice(rows, MAX_RECORDS + 1))})
    payload = canonical(body)
    bundle = {'body': body, 'sha256': hashlib.sha256(payload).hexdigest(), 'signature': base64.b64encode(private_key.sign(payload)).decode('ascii')}
    # Never produce an archive that the bounded reader will reject.
    decode_archive(canonical(bundle))
    return bundle


def verify(bundle, public_key, expected_previous=None, expected_scope=None):
    if not isinstance(public_key, Ed25519PublicKey) or not isinstance(bundle, dict) or set(bundle) != {'body', 'sha256', 'signature'}:
        raise ValueError('Invalid archive envelope')
    body = validate_body(bundle['body'])
    if not isinstance(bundle['sha256'], str) or not HEX.fullmatch(bundle['sha256']) or not isinstance(bundle['signature'], str) or len(bundle['signature']) != 88:
        raise ValueError('Invalid archive digest or signature')
    payload = canonical(body)
    if len(payload) > MAX_ARCHIVE or hashlib.sha256(payload).hexdigest() != bundle['sha256']:
        raise ValueError('Hash mismatch or archive too large')
    public_key.verify(base64.b64decode(bundle['signature'], validate=True), payload)
    if expected_previous is not None and body['previous'] != expected_previous:
        raise ValueError('Chain mismatch')
    if expected_scope is not None and body['scope'] != expected_scope:
        raise ValueError('Scope mismatch')
    return bundle['sha256']
