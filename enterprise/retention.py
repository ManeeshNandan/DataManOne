"""Remote immutable archive verification before local deletion."""
import base64
import hashlib
import json
from datetime import datetime, timezone
from .archive import verify

MAX_ARCHIVE = 100 * 1024 * 1024


def verify_remote(client, bucket, receipt, public_key, now=None):
    now = now or datetime.now(timezone.utc)
    scope = str(receipt['organisation'])
    if receipt['key'] != f"audit/{scope}/{receipt['digest']}.json" or not receipt['version'] or receipt['version'] == 'null':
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
    bundle = json.loads(raw)
    if verify(bundle, public_key, expected_previous=receipt['previous'], expected_scope=scope) != receipt['digest']:
        raise ValueError('Archive digest mismatch')
    records = bundle['body']['records']
    if not isinstance(records, list) or len(records) != receipt['event_count']:
        raise ValueError('Archive count mismatch')
    ids = {(str(row['asset_id']), str(row['source_id'])) for row in records}
    if len(ids) != len(records):
        raise ValueError('Duplicate archive members')
    return ids


def eligible_members(archive_ids, candidates):
    """Require every candidate identity to be present in the signed bundle."""
    if any((str(asset), str(source)) not in archive_ids for _, asset, source in candidates):
        raise ValueError('Archive membership mismatch')
    return [pk for pk, _, _ in candidates]
