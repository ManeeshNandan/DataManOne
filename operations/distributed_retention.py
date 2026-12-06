"""Local reconciliation of external retention; requires independently signed evidence.

Never deletes from external sinks. Execution is PostgreSQL-only and explicitly
operator-gated; existing ordinary maintenance remains local-only.
"""
import os
import uuid
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
from django.db import connection, transaction
from django.utils import timezone
from dam.models import Organisation, Event, Delivery, ArchiveMembership, RetentionDecision, Alert
from dam.services import audit
from enterprise.retention import verify_remote_records, require_matching_records
from operations.archive_records import event_record
from enterprise.hold import require_not_held
from enterprise.retention_coordination import (MAX_EVENTS, validate_plan, verify_evidence, token, load_json)
from operations.locks import maintenance_lock


def deployment():
    return token(os.environ['DMO_RETENTION_DEPLOYMENT'])


def snapshot(org, event, *, lock=False):
    if event.asset.organisation_id != org.pk or Alert.objects.filter(event=event).exists():
        raise ValueError('Event outside organisation or linked to security evidence')
    members = ArchiveMembership.objects.select_related('receipt')
    if lock:
        members = members.select_for_update(of=('self',))
    member = members.get(event=event,receipt__organisation=org)
    if member.asset_public_id != event.asset.public_id or member.source_id != event.source_id:
        raise ValueError('Archive identity mismatch')
    deliveries = Delivery.objects.filter(event=event).order_by('sink')
    if lock:
        deliveries = deliveries.select_for_update()
    rows = list(deliveries)
    if not rows or any(d.delivered_at is None for d in rows):
        raise ValueError('Missing or pending delivery history')
    receipt = member.receipt
    if receipt.retain_until <= timezone.now():
        raise ValueError('Archive expired')
    return ({'pk':event.pk,'asset':str(event.asset.public_id),'source':str(event.source_id),
             'archive':receipt.digest,'version':receipt.object_version,'occurred_at':event.occurred_at.isoformat(),
             'deliveries':{d.sink:d.delivered_at.isoformat() for d in rows}},receipt)


def plan(org_id, limit=100):
    if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
        raise ValueError('Invalid batch limit')
    now=timezone.now()
    org=Organisation.objects.get(pk=org_id)
    if org.legal_hold:
        raise ValueError('Organisation is on legal hold')
    # Subqueries avoid multiplying rows through reverse relationships.
    query=(Event.objects.filter(asset__organisation=org,occurred_at__lt=now-timedelta(days=org.retention_days),
              archivemembership__receipt__organisation=org,archivemembership__receipt__retain_until__gt=now)
           .filter(pk__in=Delivery.objects.values('event_id'))
           .exclude(pk__in=Delivery.objects.filter(delivered_at__isnull=True).values('event_id'))
           .exclude(pk__in=Alert.objects.exclude(event__isnull=True).values('event_id'))
           .select_related('asset').order_by('pk'))
    rows=[snapshot(org,event)[0] for event in query[:limit]]
    result={'version':1,'deployment':deployment(),'organisation':org.pk,'nonce':str(uuid.uuid4()),
            'created_at':now.isoformat(),'expires_at':(now+timedelta(hours=24)).isoformat(),
            'retention_days':org.retention_days,'events':rows}
    return validate_plan(result,now)


def storage():
    import boto3
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    endpoint=os.getenv('DMO_WORM_ENDPOINT') or None
    if endpoint and urlsplit(endpoint).scheme!='https':
        raise ValueError('HTTPS required')
    client=boto3.client('s3',endpoint_url=endpoint,verify=os.getenv('DMO_WORM_CA') or True)
    key=load_pem_public_key(Path(os.environ['DMO_ARCHIVE_VERIFY_KEY']).read_bytes())
    return client,os.environ['DMO_WORM_BUCKET'],key


def trusted_keys():
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from enterprise.retention_coordination import SINKS
    def key(path): return load_pem_public_key(Path(path).read_bytes())
    config=load_json(os.environ['DMO_RETENTION_SINK_KEYS'])
    if not isinstance(config,dict) or not set(config)<=SINKS:
        raise ValueError('Invalid trusted sink keys')
    return key(os.environ['DMO_RETENTION_APPROVAL_KEY']),{s:key(p) for s,p in config.items()}


def execution_enabled():
    if os.getenv('DMO_RETENTION_RECONCILE')!='1' or os.getenv('DMO_SINKS','').strip() or os.getenv('DMO_ACTIVITY_SEARCH_BACKEND')=='clickhouse':
        raise ValueError('Explicit reconciliation mode with external delivery and mirror search disabled required')
    if connection.vendor!='postgresql':
        raise ValueError('PostgreSQL row locking required')


def reconcile(plan_data, approval, attestations, *, apply=False):
    """Dry run validates evidence and live archive membership; apply is explicit.

    Caller must quiesce delivery/replay across all deployment nodes. Evidence is
    an attestation of external disposition, not an external deletion receipt.
    """
    execution_enabled()
    coordinator,sinks=trusted_keys()
    digest=verify_evidence(plan_data,approval,attestations,coordinator,sinks,deployment())
    client,bucket,key=storage()
    with maintenance_lock(connection) as acquired:
        if not acquired: raise RuntimeError('Maintenance already running')
        with transaction.atomic():
            org=Organisation.objects.select_for_update().get(pk=plan_data['organisation'])
            if org.legal_hold or org.retention_days!=plan_data['retention_days']:
                raise ValueError('Retention policy changed or hold active')
            if RetentionDecision.objects.filter(digest=digest).exists():
                raise ValueError('Plan already committed')
            ids=[r['pk'] for r in plan_data['events']]
            events={e.pk:e for e in Event.objects.filter(pk__in=ids,asset__organisation=org).select_related('asset').select_for_update(of=('self',)).order_by('pk')}
            if set(events)!=set(ids): raise ValueError('Plan event set changed')
            groups={}
            for row in plan_data['events']:
                event=events[row['pk']]
                current,receipt=snapshot(org,event,lock=True)
                if current!=row or event.occurred_at>=timezone.now()-timedelta(days=org.retention_days):
                    raise ValueError('Plan no longer matches live event')
                groups.setdefault(receipt.pk,(receipt,[]))[1].append(event_record(event))
            for receipt,rows in groups.values():
                require_not_held(client,bucket,receipt.object_key,receipt.object_version)
                archive_records=verify_remote_records(client,bucket,{'organisation':org.pk,'key':receipt.object_key,'version':receipt.object_version,'digest':receipt.digest,'previous':receipt.previous,'retain_until':receipt.retain_until,'event_count':receipt.event_count},key)
                require_matching_records(archive_records,rows)
            # Recheck time/holds after external calls. External hold changes must be coordinated by operators.
            verify_evidence(plan_data,approval,attestations,coordinator,sinks,deployment())
            for receipt,_ in groups.values():
                require_not_held(client,bucket,receipt.object_key,receipt.object_version)
            if apply:
                execution_enabled()
                RetentionDecision.objects.create(organisation=org,digest=digest,event_count=len(ids),evidence={'plan':plan_data,'approval':approval,'attestations':attestations})
                # ArchiveMembership retains the source identity for collector deduplication.
                Event.objects.filter(pk__in=ids,asset__organisation=org).delete()
                audit(org,'retention_coordinator','reconciled_local_purge',digest)
            return {'plan':digest,'organisation':org.pk,'events':len(ids),'applied':apply,'external_deletions':0}
