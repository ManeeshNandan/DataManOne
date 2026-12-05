"""Exercise the actual polling delivery contract with a native projected export."""
import json
import os
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone
from agent.poll_audit import poll_window, make_event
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
    rows = [decode(line) for line in raw.splitlines() if line.strip()]
    if not 3 <= len(rows) <= 100 or not any(r.get('succeeded') is False for r in rows) or not any(r.get('succeeded') is True for r in rows):
        raise RuntimeError('Expected permitted and denied native audit records')
    if any('sequence_group_id' not in row for row in rows):
        raise RuntimeError('Native sequence group missing')
    ids = {make_event('sqlserver-json', row, 'isolated-lab')['source_id'] for row in rows}
    if len(ids) != len(rows):
        raise RuntimeError(f'Ambiguous audit identities: {len(ids)} distinct for {len(rows)} records')
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from django.test import Client
    from dam.models import Organisation, Asset, Agent, Event, Alert, Policy
    from dam.services import issue_token
    if connection.vendor != 'sqlite' or not settings.DEBUG or Path(settings.DATABASES['default']['NAME']).resolve() != root / 'validation.sqlite3' or Organisation.objects.exists():
        raise RuntimeError('Fresh isolated database required')
    org = Organisation.objects.create(name='SQL Server connector lab')
    asset = Asset.objects.create(organisation=org, name='SQL Server audit', engine='sqlserver')
    token, digest = issue_token()
    agent = Agent.objects.create(asset=asset, name='Lab poller', token_hash=digest)
    Policy.objects.create(organisation=org, name='Read detected', operation='SELECT', status='unknown')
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
        n = poll_window(client, 'sqlserver-json', 'isolated-lab', start, end, reader=lambda *_: rows)
        counts.append((n, client.accepted, client.duplicates))
    total = len(rows)
    if counts != [(total,total,0),(total,0,total)] or Event.objects.filter(agent=agent).count() != total:
        raise RuntimeError(f'Replay accounting mismatch: expected {total}, counts {counts}, stored {Event.objects.filter(agent=agent).count()}')
    reads = Event.objects.filter(agent=agent, operation='SELECT', object_name='dbo.sample', status='unknown')
    if not reads.exists() or not Alert.objects.filter(event__in=reads).exists() or not Event.objects.filter(agent=agent, operation='INSERT', status='unknown').exists() or Event.objects.filter(agent=agent).exclude(status='unknown').exists():
        raise RuntimeError('Expected read, insert, unknown outcomes or alert missing')
    return {'status':'passed','unique_events':total,'replayed_events':total,'query_marker_excluded':True,'policy_alert':True,'permission_check_not_execution':True,'scope':'SQL Server 2022 Developer native audit projection, in-process Django SQLite; no live ODBC transport qualification','production_approved':False}



if __name__ == '__main__':
    result = run(Path(sys.argv[1]))
    with Path(sys.argv[2]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('SQL Server query-log metadata, alert and replay verified')
