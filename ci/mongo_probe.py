"""Live MongoDB Community profiler export -> real collector spool -> Django ingestion, isolated SQLite."""
import json
import os
import sys
from contextlib import closing
from pathlib import Path
from agent.collector import Spool
from agent.ack import validate_ack
from engine.batching import encode


def run(path):
    if (os.getenv('DJANGO_SETTINGS_MODULE') != 'config.release_test_settings' or
            not os.getenv('DMO_VALIDATION_DIR') or os.getenv('DMO_DB_HOST')):
        raise RuntimeError('Isolated SQLite qualification required')
    root = Path(os.environ['DMO_VALIDATION_DIR']).resolve()
    if Path(path).resolve().parent != root:
        raise RuntimeError('Audit fixture must be inside the disposable lab')
    if path.stat().st_size > 1024*1024 or b'DMO_RAW_QUERY_MARKER' in path.read_bytes():
        raise RuntimeError('Unexpected raw query content or export size')
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from django.test import Client
    from dam.models import Organisation, Asset, Agent, Event, Alert, Policy
    from dam.services import issue_token
    if connection.vendor != 'sqlite' or not settings.DEBUG or Path(settings.DATABASES['default']['NAME']).resolve() != root / 'validation.sqlite3' or Organisation.objects.exists():
        raise RuntimeError('Fresh isolated database required')
    org = Organisation.objects.create(name='MongoDB Community profiler connector lab')
    asset = Asset.objects.create(organisation=org, name='MongoDB Community profiler audit', engine='mongodb')
    token, digest = issue_token()
    agent = Agent.objects.create(asset=asset, name='Lab collector', token_hash=digest)
    Policy.objects.create(organisation=org, name='Profiled read', operation='SELECT', status='unknown')
    class InProcess:
        def __init__(self):
            self.client = Client()
            self.accepted = self.duplicates = 0
        def send(self, kind, batch):
            body = encode(batch)
            if b'DMO_RAW_QUERY_MARKER' in body:
                raise RuntimeError('Query content escaped collector')
            response = self.client.post('/api/v1/collector/' + kind + '/', body, content_type='application/json', HTTP_AUTHORIZATION='Bearer ' + token)
            if response.status_code != 200:
                raise RuntimeError('Collector API rejected native audit metadata')
            result = response.json()
            a, d = validate_ack(result, len(batch))
            self.accepted += a
            self.duplicates += d
            return result
    counts = []
    for name in ('first', 'replay'):
        client = InProcess()
        spool = Spool(root / (name + '.sqlite3'))
        with closing(spool.db):
            captured, bad = spool.capture(path, 'mongo-profile-json')
            if not captured or bad:
                raise RuntimeError('Native MongoDB Community profiler capture incomplete')
            while spool.flush(client): pass
            if spool.db.execute('SELECT count(*) FROM queue').fetchone()[0]:
                raise RuntimeError('Unexpected pending events')
        counts.append((captured, client.accepted, client.duplicates))
    total = counts[0][0]
    if counts != [(total, total, 0), (total, 0, total)] or Event.objects.filter(agent=agent).count() != total:
        raise RuntimeError('Native MongoDB Community profiler replay accounting mismatch')
    reads = Event.objects.filter(agent=agent, operation='SELECT', object_name='dmo_connector.sample', status='unknown')
    if not reads.exists() or not Alert.objects.filter(event__in=reads).exists():
        raise RuntimeError('Expected profiled read and policy alert missing')
    for operation in ('INSERT', 'UPDATE', 'DELETE'):
        if not Event.objects.filter(agent=agent, operation=operation, object_name='dmo_connector.sample', status='unknown').exists():
            raise RuntimeError('Expected profiled write operation missing')
    if Event.objects.filter(agent=agent).exclude(status='unknown').exists():
        raise RuntimeError('Profiler projection cannot establish execution outcomes')
    return {'status': 'passed', 'format': 'mongo-profile-json', 'unique_events': total, 'replayed_events': total,
            'crud_detected': True, 'outcome_not_inferred': True, 'policy_alert': True,
            'query_marker_excluded': True, 'scope': 'MongoDB 8.0 profiler projection, durable spool and in-process Django SQLite; not Enterprise Audit', 'production_approved': False}



if __name__ == '__main__':
    result = run(Path(sys.argv[1]))
    with Path(sys.argv[2]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('MongoDB Community profiler native audit collection, policy and replay verified')
