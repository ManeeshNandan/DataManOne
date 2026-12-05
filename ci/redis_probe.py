"""Disposable Redis TLS source and real isolated Django ingestion qualification."""
import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import quote
from agent.redis_acl import adapt_acl, collect_once, connect_source
from engine.batching import encode


def run():
    if (os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted' or
            os.getenv('DJANGO_SETTINGS_MODULE') != 'config.release_test_settings' or os.getenv('DMO_DB_HOST')):
        raise RuntimeError('Disposable hosted SQLite lab required')
    root = Path(os.environ['DMO_VALIDATION_DIR']).resolve()
    ca = str(root / 'ca.crt')
    port = int(os.environ['DMO_REDIS_LAB_PORT'])
    if not 1024 <= port <= 65535:
        raise RuntimeError('Expected isolated dynamic port')
    import redis
    base = f'rediss://127.0.0.1:{port}/0'
    admin = connect_source(base, ca)
    # This container has no host exposure other than a disposable loopback TLS port.
    import time
    for _ in range(30):
        try:
            if admin.ping(): break
        except redis.exceptions.ConnectionError:
            time.sleep(1)
    if not admin.ping():
        raise RuntimeError('Redis TLS readiness failed')
    wrong = connect_source(base.replace('127.0.0.1', 'localhost'), ca)
    try:
        wrong.ping()
    except redis.exceptions.ConnectionError:
        pass
    else:
        raise RuntimeError('Certificate hostname mismatch accepted')
    finally:
        wrong.close()
    untrusted = connect_source(base)
    try:
        untrusted.ping()
    except redis.exceptions.ConnectionError:
        pass
    else:
        raise RuntimeError('Untrusted certificate accepted')
    finally:
        untrusted.close()
    reader_material, actor_material = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    admin.execute_command('ACL', 'SETUSER', 'dmo_reader', 'reset', 'on', '>'+reader_material, '-@all', '+acl|log', '+ping', '+client|setinfo')
    admin.execute_command('ACL', 'SETUSER', 'dmo_actor', 'reset', 'on', '>'+actor_material, '-@all', '~allowed:*', '&allowed:*', '+get', '+publish', '+client|setinfo')
    def user_conn(user, material):
        return connect_source(f'rediss://{user}:{quote(material, safe="")}@127.0.0.1:{port}/0', ca)
    actor = user_conn('dmo_actor', actor_material)
    reader = user_conn('dmo_reader', reader_material)
    bad = user_conn('dmo_actor', secrets.token_urlsafe(32))
    try:
        bad.ping()
    except redis.exceptions.AuthenticationError:
        pass
    else:
        raise RuntimeError('Expected authentication denial')
    finally:
        bad.close()
    def denied(action):
        try:
            action()
        except redis.exceptions.NoPermissionError:
            return
        raise RuntimeError('Expected ACL denial')
    marker = 'DMO_RAW_QUERY_MARKER'
    denied(lambda: actor.get(marker))
    denied(lambda: actor.set('allowed:test', marker))
    denied(lambda: actor.publish(marker, 'synthetic'))
    source = 'isolated-redis-lab'
    rows = reader.acl_log(count=128)
    def field(row, key):
        val = row.get(key, row.get(key.encode()))
        return val.decode() if isinstance(val, bytes) else val
    if not {'auth', 'command', 'key', 'channel'} <= {field(row, 'reason') for row in rows} or not any(marker in str(field(row, 'object')) for row in rows):
        raise RuntimeError('Missing native denial reasons or marker')
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from django.test import Client
    from dam.models import Organisation, Asset, Agent, Event, Alert, Policy
    from dam.services import issue_token
    if connection.vendor != 'sqlite' or not settings.DEBUG or Path(settings.DATABASES['default']['NAME']).resolve() != root/'validation.sqlite3' or Organisation.objects.exists():
        raise RuntimeError('Fresh isolated database required')
    org = Organisation.objects.create(name='Redis ACL connector lab')
    asset = Asset.objects.create(organisation=org, name='Redis ACL', engine='redis')
    token, digest = issue_token()
    agent = Agent.objects.create(asset=asset, name='Lab poller', token_hash=digest)
    Policy.objects.create(organisation=org, name='Authentication denial', operation='LOGIN', status='failed')
    class InProcess:
        def __init__(self): self.client = Client()
        def send(self, kind, body):
            raw = encode(body)
            if marker.encode() in raw or b'client-info' in raw or b'"object"' in raw:
                raise RuntimeError('Sensitive source content escaped')
            response = self.client.post('/api/v1/collector/'+kind+'/', raw, content_type='application/json', HTTP_AUTHORIZATION='Bearer '+token)
            if response.status_code != 200:
                raise RuntimeError('Collector rejected Redis metadata')
            return response.json()
    client = InProcess()
    first = collect_once(reader, client, source)
    replay = collect_once(reader, client, source)
    total = len(rows)
    if (first['accepted'], first['duplicates'], replay['accepted'], replay['duplicates']) != (total, 0, 0, total):
        raise RuntimeError('Redis replay accounting mismatch')
    initial_ids = {adapt_acl(row, source)['source_id'] for row in rows}
    denied(lambda: actor.get(marker))
    updated = reader.acl_log(count=128)
    updated_ids = {adapt_acl(row, source)['source_id'] for row in updated}
    if len(updated) != total or len(updated_ids-initial_ids) != 1 or max(int(field(row, 'count')) for row in updated if field(row,'reason') == 'key') < 2:
        raise RuntimeError('Expected coalesced denial observation update')
    third = collect_once(reader, client, source)
    if third['accepted'] != 1 or third['duplicates'] != total-1 or Event.objects.filter(agent=agent).count() != total+1:
        raise RuntimeError('Aggregate observation accounting mismatch')
    auth = Event.objects.filter(agent=agent, operation='LOGIN', status='failed')
    if not auth.exists() or not Alert.objects.filter(event__in=auth).exists() or Event.objects.filter(agent=agent).exclude(status='failed').exists():
        raise RuntimeError('Expected denial metadata and alert missing')
    if {adapt_acl(row, source)['source_id'] for row in reader.acl_log(count=128)} != updated_ids:
        raise RuntimeError('ACL source log unexpectedly changed')
    agent.refresh_from_db()
    if agent.last_seen is None:
        raise RuntimeError('Expected collector heartbeat')
    for conn in (reader, actor, admin): conn.close()
    return {'status':'passed','initial_observations':total,'replayed_observations':total,'new_aggregate_observations':1,'auth_command_key_channel':True,'policy_alert':True,'source_tls_verified':True,'wrong_hostname_rejected':True,'untrusted_certificate_rejected':True,'raw_marker_excluded':True,'source_log_preserved':True,'production_approved':False,'scope':'Redis 7.2 TLS source, aggregate ACL denials and in-process Django SQLite; not full command audit'}


if __name__ == '__main__':
    result = run()
    with Path(sys.argv[1]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('Redis TLS ACL denial snapshots, replay, aggregation and policy alert verified')
