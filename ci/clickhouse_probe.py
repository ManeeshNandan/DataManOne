"""Exercise the actual polling delivery contract with a native projected export."""
import json
import os
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone
from agent.poll_audit import poll_window
from agent.ack import validate_ack
from engine.batching import encode
from engine.strict_json import decode


def run(path):
    if os.getenv('DJANGO_SETTINGS_MODULE') != 'config.release_test_settings' or not os.getenv('DMO_VALIDATION_DIR') or os.getenv('DMO_DB_HOST'):
        raise RuntimeError('Isolated SQLite qualification required')
    root = Path(os.environ['DMO_VALIDATION_DIR']).resolve()
    if Path(path).resolve().parent != root:
        raise RuntimeError('Expected disposable audit fixture')
    raw = Path(path).read_bytes()
    if len(raw) > 1024*1024 or b'DMO_RAW_QUERY_MARKER' in raw:
        raise RuntimeError('Unexpected query projection')
    rows = [decode(line) for line in raw.splitlines()]
    if len(rows) != 3 or {r['query_id'] for r in rows} != {'dmo_ci_insert','dmo_ci_read','dmo_ci_failure'}:
        raise RuntimeError('Expected three terminal query events')
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from django.test import Client
    from dam.models import Organisation, Asset, Agent, Event, Alert, Policy
    from dam.services import issue_token
    if connection.vendor != 'sqlite' or not settings.DEBUG or Path(settings.DATABASES['default']['NAME']).resolve() != root / 'validation.sqlite3' or Organisation.objects.exists():
        raise RuntimeError('Fresh isolated database required')
    org = Organisation.objects.create(name='ClickHouse connector lab')
    asset = Asset.objects.create(organisation=org, name='ClickHouse audit', engine='clickhouse')
    token, digest = issue_token()
    agent = Agent.objects.create(asset=asset, name='Lab poller', token_hash=digest)
    Policy.objects.create(organisation=org, name='Read detected', operation='SELECT', status='success')
    class InProcess:
        def __init__(self):
            self.client = Client()
            self.accepted = self.duplicates = 0
        def send(self, kind, batch):
            body = encode(batch)
            if b'DMO_RAW_QUERY_MARKER' in body:
                raise RuntimeError('Query content escaped poller')
            response = self.client.post('/api/v1/collector/' + kind + '/', body, content_type='application/json', HTTP_AUTHORIZATION='Bearer ' + token)
            if response.status_code != 200:
                raise RuntimeError('Collector API rejected metadata')
            result = response.json()
            a, d = validate_ack(result, len(batch))
            self.accepted += a
            self.duplicates += d
            return result
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    end = start + timedelta(hours=2)
    counts = []
    for _ in range(2):
        client = InProcess()
        n = poll_window(client, 'clickhouse-json', 'isolated-lab', start, end, reader=lambda *_: rows)
        counts.append((n, client.accepted, client.duplicates))
    if counts != [(3,3,0),(3,0,3)] or Event.objects.filter(agent=agent).count() != 3:
        raise RuntimeError('Replay accounting mismatch')
    read = Event.objects.get(agent=agent, session='dmo_ci_read', operation='SELECT', status='success', rows=2)
    if not Alert.objects.filter(event=read).exists() or not Event.objects.filter(agent=agent, session='dmo_ci_insert', operation='INSERT', status='success').exists() or not Event.objects.filter(agent=agent, session='dmo_ci_failure', status='failed', rows__isnull=True).exists():
        raise RuntimeError('Expected read, insert, failure or alert missing')
    return {'status':'passed','unique_events':3,'replayed_events':3,'query_marker_excluded':True,'policy_alert':True,'scope':'Live ClickHouse 25.8 query-log projection, poll delivery contract via in-process Django SQLite; not live HTTPS source polling','production_approved':False}


if __name__ == '__main__':
    result = run(Path(sys.argv[1]))
    with Path(sys.argv[2]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('ClickHouse query-log metadata, alert and replay verified')
