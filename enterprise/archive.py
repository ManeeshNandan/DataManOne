"""Signed, optionally externally retained audit batches. Signer key must be separate from storage."""
import json,hashlib,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')

def seal(rows,private_key,scope,previous=''):
    body={'version':1,'scope':scope,'previous':previous,'records':list(rows)}
    payload=canonical(body);digest=hashlib.sha256(payload).hexdigest()
    return {'body':body,'sha256':digest,'signature':base64.b64encode(private_key.sign(payload)).decode('ascii')}

def verify(bundle,public_key,expected_previous=None,expected_scope=None):
    if set(bundle)!={'body','sha256','signature'}: raise ValueError('Invalid archive envelope')
    body=bundle['body'];payload=canonical(body)
    if hashlib.sha256(payload).hexdigest()!=bundle['sha256']:raise ValueError('Hash mismatch')
    public_key.verify(base64.b64decode(bundle['signature'],validate=True),payload)
    if expected_previous is not None and body['previous']!=expected_previous:raise ValueError('Chain mismatch')
    if expected_scope is not None and body['scope']!=expected_scope:raise ValueError('Scope mismatch')
    return bundle['sha256']
