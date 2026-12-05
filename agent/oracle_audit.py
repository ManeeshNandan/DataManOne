"""Oracle unified audit outcome and identity validation."""
from datetime import datetime, timezone
import re


def audit_timestamp(value):
    if not isinstance(value, str):
        raise ValueError('Oracle audit timestamp must be offset-aware text')
    stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.tzinfo is None:
        raise ValueError('Missing Oracle audit time zone')
    return stamp.astimezone(timezone.utc).isoformat()


def oracle_driver_timestamp(value):
    if not isinstance(value, datetime):
        raise ValueError('Expected Oracle driver datetime')
    # EVENT_TIMESTAMP_UTC is TIMESTAMP(6), not a local timestamp.
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def return_status(value):
    if value is None:
        return 'unknown'
    if type(value) is not int or not 0 <= value < 2**31:
        raise ValueError('Invalid Oracle return code')
    return 'success' if value == 0 else 'failed'


def validate_identity(row):
    for key in ('DBID', 'INSTANCE_ID', 'SESSIONID', 'ENTRY_ID', 'STATEMENT_ID'):
        value = row[key]
        if type(value) is int and 0 <= value < 2**64:
            continue
        if isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]{0,19}', value) and int(value) < 2**64:
            continue
        raise ValueError('Invalid Oracle audit identity')
    audit_timestamp(row['EVENT_TIMESTAMP_UTC'])
