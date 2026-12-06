"""Remote immutable archive verification before local deletion."""
import base64
import hashlib
from datetime import datetime, timezone
from .archive import verify, decode_archive, canonical, MAX_ARCHIVE, MAX_RECORDS, HEX


def identity(row):
    values = (row.get('asset_id'), row.get('source_id'))
    if any(not isinstance(v, str) or not 1 <= len(v) <= 128 for v in values):
        raise ValueError('Invalid archive member identity')
    return values


def verify_remote_records(client, bucket, receipt, public_key, now=None):
    now = now or datetime.now(timezone.utc)
    scope = str(receipt['organisation'])
    if (type(receipt['organisation']) is not int or receipt['organisation'] < 1 or
            not isinstance(receipt['digest'], str) or not HEX.fullmatch(receipt['digest']) or
            not isinstance(receipt['previous'], str) or (receipt['previous'] and not HEX.fullmatch(receipt['previous'])) or
            receipt['key'] != f"audit/{scope}/{receipt['digest']}.json" or
            not isinstance(receipt['version'], str) or not 1 <= len(receipt['version']) <= 1024 or receipt['version'] == 'null' or
            type(receipt['event_count']) is not int or not 1 <= receipt['event_count'] <= MAX_RECORDS):
        raise ValueError('Invalid archive receipt')
    args = {'Bucket': bucket, 'Key': receipt['key'], 'VersionId': receipt['version']}
    ret = client.get_object_retention(**args)['Retention']
    if ret['Mode'] != 'COMPLIANCE' or ret['RetainUntilDate'] <= now or ret['RetainUntilDate'] < receipt['retain_until']:
        raise ValueError('Archive protection expired or reduced')
    meta = client.head_object(**args, ChecksumMode='ENABLED')
    size = meta['ContentLength']
    if type(size) is not int or not 0 < size <= MAX_ARCHIVE:
        raise ValueError('Archive size outside bounds')
    body = client.get_object(**args)['Body']
    try:
        raw = body.read(size + 1)
    finally:
        body.close()
    if len(raw) != size or base64.b64encode(hashlib.sha256(raw).digest()).decode() != meta.get('ChecksumSHA256'):
        raise ValueError('Archive checksum mismatch')
    bundle = decode_archive(raw)
    if verify(bundle, public_key, expected_previous=receipt['previous'], expected_scope=scope) != receipt['digest']:
        raise ValueError('Archive digest mismatch')
    records = bundle['body']['records']
    if len(records) != receipt['event_count']:
        raise ValueError('Archive count mismatch')
    members = {identity(row): row for row in records}
    if len(members) != len(records):
        raise ValueError('Duplicate archive members')
    return members


def verify_remote(client, bucket, receipt, public_key, now=None):
    """Compatibility helper for membership-only consumers; not a purge decision."""
    return set(verify_remote_records(client, bucket, receipt, public_key, now))


def eligible_members(archive_ids, candidates):
    if any((str(asset), str(source)) not in archive_ids for _, asset, source in candidates):
        raise ValueError('Archive membership mismatch')
    return [pk for pk, _, _ in candidates]


def require_matching_records(archived, current):
    """Compare the entire signed v1 event projection, not just its identity."""
    for row in current:
        key = identity(row)
        if key not in archived or canonical(archived[key]) != canonical(row):
            raise ValueError('Archived event content mismatch; retain source')
