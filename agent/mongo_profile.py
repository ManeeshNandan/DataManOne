"""Restricted MongoDB Community profiler projection, not an audit trail."""
import re

FIELDS = {'event_time', 'namespace', 'operation'}
OPERATIONS = frozenset(('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z')
NAMESPACE = re.compile(r'([A-Za-z0-9_]{1,63})\.([A-Za-z0-9_]{1,128})')


def adapt(record, uid):
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError('Expected metadata-only MongoDB profiler projection')
    stamp, namespace, operation = (record[k] for k in ('event_time', 'namespace', 'operation'))
    if not isinstance(stamp, str) or not STAMP.fullmatch(stamp):
        raise ValueError('Expected UTC millisecond timestamp')
    match = NAMESPACE.fullmatch(namespace) if isinstance(namespace, str) else None
    if not match:
        raise ValueError('Unsupported profiler namespace')
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ValueError('Unsupported profiler operation')
    return {'source_id': uid, 'occurred_at': stamp, 'database': match[1],
            'object_name': namespace, 'operation': operation, 'status': 'unknown'}
