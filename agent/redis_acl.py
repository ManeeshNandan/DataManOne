"""Redis 7.2+ aggregated ACL denial telemetry, not a general command audit log."""
import argparse
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from agent.collector import Client
from agent.ack import validate_ack
from engine.events import normalize

SNAPSHOT_LIMIT = 128


def adapt_acl(row, source):
    if not isinstance(row, dict) or not isinstance(source, str) or not 1 <= len(source) <= 128:
        raise ValueError('Invalid Redis audit source or row')

    def get(key):
        binary = key.encode('ascii')
        if key in row and binary in row:
            raise ValueError('Ambiguous Redis audit field')
        if key not in row and binary not in row:
            raise ValueError('Missing Redis 7.2+ audit metadata')
        return row[key] if key in row else row[binary]

    def text(value):
        if isinstance(value, bytes):
            value = value.decode('utf-8', errors='strict')
        if not isinstance(value, str):
            raise ValueError('Invalid Redis audit text')
        return value

    def number(key):
        value = get(key)
        if isinstance(value, (str, bytes)):
            value = text(value)
            if not re.fullmatch(r'0|[1-9][0-9]{0,19}', value):
                raise ValueError('Invalid Redis audit integer')
            value = int(value)
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError('Invalid Redis audit integer')
        return value

    created, updated, entry, count = (number(k) for k in ('timestamp-created', 'timestamp-last-updated', 'entry-id', 'count'))
    reason = text(get('reason'))
    if not count or updated < created or reason not in ('auth', 'command', 'key', 'channel'):
        raise ValueError('Invalid Redis denial observation')
    try:
        stamp = (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=updated)).isoformat()
    except OverflowError as exc:
        raise ValueError('Invalid Redis audit timestamp') from exc
    # Retain IDs for valid integer metadata from previous versions. Updated aggregate
    # observations are distinct events; they are not an exact count of denied commands.
    identity = str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([source, str(entry), str(created), str(updated), str(count)])))
    event = {'source_id': identity, 'occurred_at': stamp, 'db_user': text(get('username')),
             'operation': 'LOGIN' if reason == 'auth' else 'UNKNOWN', 'status': 'failed', 'app': 'Redis ACL LOG'}
    normalize(event)  # Reject rather than silently truncate invalid metadata.
    return event


def connect_source(url, ca=None):
    # redis-py URL query options take precedence over keyword arguments. Do not
    # allow a URL to override certificate verification or select another database.
    parsed = urlsplit(url)
    if (parsed.scheme != 'rediss' or not parsed.hostname or parsed.query or parsed.fragment
            or parsed.path not in ('', '/', '/0')):
        raise ValueError('Verified Redis TLS URL without options required')
    import redis
    return redis.Redis.from_url(url, ssl_cert_reqs='required', ssl_check_hostname=True,
                                ssl_ca_certs=ca, socket_timeout=5, socket_connect_timeout=5,
                                protocol=2)


def collect_once(conn, client, source):
    rows = conn.acl_log(count=SNAPSHOT_LIMIT)
    if not isinstance(rows, list) or len(rows) > SNAPSHOT_LIMIT:
        raise ValueError('Invalid Redis ACL snapshot')
    events = [adapt_acl(row, source) for row in rows]
    if len({event['source_id'] for event in events}) != len(events):
        raise ValueError('Duplicate Redis observation in snapshot')
    accepted = duplicates = 0
    if events:
        accepted, duplicates = validate_ack(client.send('events', events), len(events))
    if client.send('heartbeat', {}) != {'ok': True}:
        raise RuntimeError('Invalid collector heartbeat acknowledgement')
    return {'observations': len(events), 'accepted': accepted, 'duplicates': duplicates,
            'snapshot_at_limit': len(rows) == SNAPSHOT_LIMIT}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--server', default=os.getenv('DMO_SERVER', 'https://localhost'))
    p.add_argument('--source', required=True)
    p.add_argument('--ca')
    p.add_argument('--allow-local-http', action='store_true')
    p.add_argument('--interval', type=int, default=0)
    a = p.parse_args()
    if a.interval < 0 or 0 < a.interval < 5:
        p.error('Use 0 or at least 5 seconds')
    conn = connect_source(os.environ['DMO_REDIS_SOURCE_URL'], os.getenv('DMO_REDIS_SOURCE_CA') or None)
    client = Client(a.server, os.environ['DMO_AGENT_TOKEN'], a.allow_local_http, a.ca)
    try:
        while True:
            try:
                report = collect_once(conn, client, a.source)
                print(json.dumps(report), flush=True)
                if report['snapshot_at_limit']:
                    print('Redis ACL snapshot at limit; older denials may be missing', flush=True)
            except Exception as exc:
                print('Redis polling failed: ' + type(exc).__name__, flush=True)
                if not a.interval:
                    return 1
            if not a.interval:
                return 0
            time.sleep(a.interval)
    finally:
        conn.close()


if __name__ == '__main__':
    raise SystemExit(main())
