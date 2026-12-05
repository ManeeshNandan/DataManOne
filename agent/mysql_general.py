"""Restricted MySQL Community general-log metadata projection (not execution audit)."""
import re

FIELDS = {'event_time', 'thread_id', 'operation'}
OPERATIONS = frozenset(('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'LOGIN', 'LOGOUT', 'UNKNOWN'))
UTC_STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')


def adapt(record, uid):
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError('Expected metadata-only general log projection')
    stamp, thread, op = (record[k] for k in ('event_time', 'thread_id', 'operation'))
    if not isinstance(stamp, str) or not UTC_STAMP.fullmatch(stamp):
        raise ValueError('Expected UTC microsecond timestamp')
    if not isinstance(thread, str) or not re.fullmatch(r'[0-9]{1,20}', thread) or int(thread) >= 2**64:
        raise ValueError('Invalid MySQL thread identifier')
    if not isinstance(op, str) or op not in OPERATIONS:
        raise ValueError('Unexpected projected operation')
    return {'source_id': uid, 'occurred_at': stamp, 'session': thread, 'operation': op, 'status': 'unknown'}
