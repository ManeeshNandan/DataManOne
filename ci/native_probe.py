"""Synthetic deployment checks, run only on the isolated CI database."""
import os
import sys
from pathlib import Path


def main():
    if os.environ.get('DMO_CI_LAB') != '1' or os.environ.get('DMO_DB_PORT') != '55431':
        raise RuntimeError('Disposable qualification database required')
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import django
    django.setup()
    from dam.models import Organisation, Asset, Agent, Event, Alert, Policy
    from dam.services import issue_token
    if sys.argv[1:] == ['seed']:
        org = Organisation.objects.create(name='CI qualification only')
        asset = Asset.objects.create(organisation=org, name='CI pgAudit', engine='postgresql')
        token, digest = issue_token()
        Agent.objects.create(asset=asset, name='CI collector', token_hash=digest)
        Policy.objects.create(organisation=org, name='Synthetic read detection', operation='SELECT', object_pattern='public.dmo_ci_probe')
        print(token)
    elif sys.argv[1:] == ['verify']:
        agent = Agent.objects.get(name='CI collector')
        events = Event.objects.filter(agent=agent, database='dmo_monitor', operation='SELECT', object_name='public.dmo_ci_probe')
        if events.count() != 1 or not Alert.objects.filter(event__in=events).exists() or not agent.last_seen:
            raise RuntimeError('Native audit ingestion, deduplication, policy or heartbeat check failed')
        print('Native pgAudit SELECT, deduplication, policy alert and heartbeat verified')
    elif sys.argv[1:] == ['verify-load']:
        agent = Agent.objects.get(name='CI collector')
        if Event.objects.filter(agent=agent, database='dmo_ci_load').count() != 400:
            raise RuntimeError('Concurrent ingestion event count mismatch')
        print('400 unique concurrent-load events verified')
    elif sys.argv[1:] == ['seed-burst']:
        import json
        tokens=[]
        for org_index in range(2):
            org=Organisation.objects.create(name=f'CI burst org {org_index}')
            Policy.objects.create(organisation=org,name='Synthetic burst detection',
                                  operation='SELECT',object_pattern='public.burst_0')
            for asset_index in range(2):
                asset=Asset.objects.create(organisation=org,name=f'CI burst {org_index}-{asset_index}',engine='postgresql')
                token,digest=issue_token()
                Agent.objects.create(asset=asset,name='CI burst collector',token_hash=digest)
                tokens.append(token)
        print(json.dumps(tokens))
    elif sys.argv[1:] == ['verify-burst']:
        from operations.burst_capacity import source_id, EVENTS_PER_COLLECTOR, EVENTS
        agents=list(Agent.objects.filter(name='CI burst collector').select_related('asset'))
        if len(agents)!=4 or len({a.asset_id for a in agents})!=4 or len({a.asset.organisation_id for a in agents})!=2:
            raise RuntimeError('Incorrect burst collector topology')
        expected={(source_id(i),f'public.burst_{i}') for i in range(EVENTS_PER_COLLECTOR)}
        for agent in agents:
            events=Event.objects.filter(agent=agent,asset=agent.asset,database='dmo_ci_burst')
            rows=list(events.values_list('source_id','object_name'))
            if len(rows)!=EVENTS_PER_COLLECTOR or set(rows)!=expected:
                raise RuntimeError('Multi-asset event integrity mismatch')
            if not Alert.objects.filter(event__in=events,asset=agent.asset,event__object_name='public.burst_0').exists():
                raise RuntimeError('Burst policy assertion failed')
        if Event.objects.filter(database='dmo_ci_burst').count()!=EVENTS:
            raise RuntimeError('Unexpected cross-asset burst events')
        print('All 4000 burst events verified with asset-scoped IDs and policy alerts')
    elif sys.argv[1:] == ['verify-reliability']:
        agent = Agent.objects.get(name='CI collector')
        for database, count in [('dmo_ci_outage', 250), ('dmo_ci_sustained', 12000)]:
            rows = list(Event.objects.filter(agent=agent, database=database).values_list('object_name', flat=True))
            if len(rows) != count or set(rows) != {f'public.probe_{i}' for i in range(count)}:
                raise RuntimeError('Reliability event integrity check failed: ' + database)
        print('All 12250 reliability events present exactly once')
    else:
        raise ValueError('Expected seed, verify, verify-load, seed-burst, verify-burst or verify-reliability')


if __name__ == '__main__':
    main()
