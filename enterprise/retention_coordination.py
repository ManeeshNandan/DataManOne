"""Signed, bounded external retention reconciliation. No remote deletion API.

Attestations are operator evidence, not proof of deletion. Keys must be controlled
by independent sink custodians. Local purge requires a separately approved plan.
"""
import base64
import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from engine.strict_json import decode
from enterprise.archive import canonical

SINKS = frozenset({'clickhouse', 'kafka', 'syslog'})
MAX_EVENTS = 500
MAX_BYTES = 2 * 1024 * 1024
HEX = re.compile(r'[0-9a-f]{64}\Z')
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('Invalid timestamp')
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError('UTC timestamp required')
    return parsed


def ident(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError('Canonical UUID required')
    return value


def token(value):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise ValueError('Invalid identifier')
    return value


def positive(value):
    if type(value) is not int or not 0 < value <= 2**63-1:
        raise ValueError('Invalid numeric identifier')
    return value


def validate_plan(plan, now=None):
    now = now or datetime.now(timezone.utc)
    if not isinstance(plan, dict) or set(plan) != {'version','deployment','organisation','nonce','created_at','expires_at','retention_days','events'} or type(plan['version']) is not int or plan['version'] != 1:
        raise ValueError('Invalid plan schema')
    token(plan['deployment']); positive(plan['organisation']); ident(plan['nonce'])
    created, expires = timestamp(plan['created_at']), timestamp(plan['expires_at'])
    if not created <= now < expires or not timedelta(0) < expires-created <= timedelta(hours=24):
        raise ValueError('Invalid or expired plan')
    if not 1 <= positive(plan['retention_days']) <= 3650:
        raise ValueError('Invalid retention days')
    events = plan['events']
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
        raise ValueError('Invalid batch size')
    seen = set()
    pks = set()
    for row in events:
        if not isinstance(row, dict) or set(row) != {'pk','asset','source','archive','version','occurred_at','deliveries'}:
            raise ValueError('Invalid event schema')
        pk = positive(row['pk']); identity = (ident(row['asset']), ident(row['source']))
        if pk in pks or identity in seen:
            raise ValueError('Duplicate event')
        pks.add(pk); seen.add(identity)
        if not isinstance(row['archive'], str) or not HEX.fullmatch(row['archive']):
            raise ValueError('Invalid archive digest')
        if not isinstance(row['version'], str) or not 1 <= len(row['version']) <= 1024 or row['version'] == 'null' or any(ord(c)<32 for c in row['version']):
            raise ValueError('Invalid archive version')
        if timestamp(row['occurred_at']) >= created-timedelta(days=plan['retention_days']):
            raise ValueError('Event not expired at planning time')
        ds = row['deliveries']
        if not isinstance(ds, dict) or not ds or not set(ds) <= SINKS:
            raise ValueError('Unknown or empty delivery history')
        for value in ds.values():
            if timestamp(value) > created:
                raise ValueError('Delivery must predate plan')
    return plan


def plan_digest(plan):
    return hashlib.sha256(canonical(plan)).hexdigest()


def coverage(plan, sink):
    if sink not in SINKS:
        raise ValueError('Unknown sink')
    rows = sorted((r['asset'],r['source'],r['deliveries'][sink]) for r in plan['events'] if sink in r['deliveries'])
    if not rows:
        raise ValueError('No delivery for sink')
    return hashlib.sha256(canonical(rows)).hexdigest()


def required_sinks(plan):
    return set().union(*(set(r['deliveries']) for r in plan['events']))


def _sign(body, key):
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Ed25519 private key required')
    return {'body':body, 'signature':base64.b64encode(key.sign(canonical(body))).decode('ascii')}


def _verify(envelope, key):
    if not isinstance(key, Ed25519PublicKey) or not isinstance(envelope, dict) or set(envelope) != {'body','signature'} or not isinstance(envelope['body'],dict):
        raise ValueError('Invalid signed evidence')
    signature = envelope['signature']
    if not isinstance(signature,str) or len(signature)!=88:
        raise ValueError('Invalid signature')
    key.verify(base64.b64decode(signature,validate=True),canonical(envelope['body']))
    return envelope['body']


def attest(plan, sink, reference, key, now=None):
    now = now or datetime.now(timezone.utc)
    validate_plan(plan, now)
    return _sign({'version':1,'kind':'sink-reconciliation','deployment':plan['deployment'],
        'organisation':plan['organisation'],'plan':plan_digest(plan),'sink':sink,'coverage':coverage(plan,sink),
        'disposition':'all_external_copies_expired_and_removed','replay_fenced':True,
        'reference':token(reference),'verified_at':now.isoformat()},key)


def approve(plan, reference, key, attestations, now=None):
    now = now or datetime.now(timezone.utc)
    validate_plan(plan, now)
    if not isinstance(attestations,dict) or set(attestations)!=required_sinks(plan):
        raise ValueError('Complete sink evidence required for approval')
    return _sign({'version':1,'kind':'local-purge-approval','deployment':plan['deployment'],
        'organisation':plan['organisation'],'plan':plan_digest(plan),'reference':token(reference),
        'approved_at':now.isoformat(),'attestations_digest':hashlib.sha256(canonical(attestations)).hexdigest()},key)


def verify_evidence(plan, approval, attestations, coordinator_key, sink_keys, deployment, now=None):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    now = now or datetime.now(timezone.utc)
    validate_plan(plan, now)
    if deployment != plan['deployment']:
        raise ValueError('Wrong deployment')
    required = required_sinks(plan)
    if not isinstance(attestations,dict) or set(attestations) != required or not required <= set(sink_keys):
        raise ValueError('Missing or unexpected sink evidence')
    keys = [coordinator_key,*[sink_keys[s] for s in sorted(required)]]
    if not all(isinstance(k,Ed25519PublicKey) for k in keys) or len({k.public_bytes(Encoding.Raw,PublicFormat.Raw) for k in keys}) != len(keys):
        raise ValueError('Independent signing keys required')
    digest = plan_digest(plan)
    def common(body, kind, field, extra):
        if set(body) != {'version','kind','deployment','organisation','plan','reference',field}|extra:
            raise ValueError('Invalid evidence schema')
        if type(body['version']) is not int or body['version']!=1 or body['kind']!=kind or type(body['organisation']) is not int or body['organisation']!=plan['organisation'] or body['deployment']!=deployment or body['plan']!=digest:
            raise ValueError('Evidence scope mismatch')
        token(body['reference'])
        if not timestamp(plan['created_at']) <= timestamp(body[field]) <= now:
            raise ValueError('Invalid evidence time')
    approved=_verify(approval,coordinator_key)
    common(approved,'local-purge-approval','approved_at',{'attestations_digest'})
    if approved['attestations_digest']!=hashlib.sha256(canonical(attestations)).hexdigest():
        raise ValueError('Approval does not bind exact attestations')
    for sink in sorted(required):
        body=_verify(attestations[sink],sink_keys[sink])
        common(body,'sink-reconciliation','verified_at',{'sink','coverage','disposition','replay_fenced'})
        if timestamp(body['verified_at'])>timestamp(approved['approved_at']):
            raise ValueError('Approval must follow sink verification')
        if body['sink']!=sink or body['coverage']!=coverage(plan,sink) or body['disposition']!='all_external_copies_expired_and_removed' or body['replay_fenced'] is not True:
            raise ValueError('Incomplete sink reconciliation')
    return digest


def load_json(path):
    from pathlib import Path
    with Path(path).open('rb') as stream:
        return decode(stream.read(MAX_BYTES+1),max_bytes=MAX_BYTES,max_nodes=50000)


def save_json(path, value):
    import os
    data=canonical(value)
    if len(data)>MAX_BYTES: raise ValueError('Evidence too large')
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())
