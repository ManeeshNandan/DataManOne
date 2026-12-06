"""Bounded, tenant-locked purge. Never removes external copies automatically."""
import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
from django.db import transaction
from django.utils import timezone
from dam.models import Organisation, Event, Delivery, ArchiveReceipt, Alert
from dam.services import audit
from enterprise.retention import verify_remote_records, require_matching_records
from operations.archive_records import event_record
from enterprise.hold import require_not_held


def purge_verified(write, error):
    if os.getenv('DMO_SINKS'):
        error('Purge disabled while external sinks are configured.'); return
    # Disable destructive retention if a ClickHouse mirror is still readable.
    if os.getenv('DMO_ACTIVITY_SEARCH_BACKEND') == 'clickhouse':
        error('Purge disabled while ClickHouse search is enabled.'); return
    import boto3
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    endpoint = os.getenv('DMO_WORM_ENDPOINT') or None
    if endpoint and urlsplit(endpoint).scheme != 'https':
        raise ValueError('HTTPS required')
    key = load_pem_public_key(Path(os.environ['DMO_ARCHIVE_VERIFY_KEY']).read_bytes())
    client = boto3.client('s3', endpoint_url=endpoint, verify=os.getenv('DMO_WORM_CA') or True)
    bucket = os.environ['DMO_WORM_BUCKET']
    failures = 0
    for oid in Organisation.objects.filter(legal_hold=False).values_list('pk', flat=True).iterator():
        try:
            purged = 0
            with transaction.atomic():
                org = Organisation.objects.select_for_update().get(pk=oid)
                if org.legal_hold: continue
                now = timezone.now()
                # A historic delivery is also an external copy; retain it even if sinks disabled.
                candidates = Event.objects.filter(asset__organisation=org, occurred_at__lt=now-timedelta(days=org.retention_days), archivemembership__receipt__organisation=org, archivemembership__receipt__retain_until__gt=now).exclude(pk__in=Delivery.objects.values('event_id')).exclude(pk__in=Alert.objects.exclude(event__isnull=True).values('event_id'))
                receipt_ids = list(candidates.order_by('archivemembership__receipt_id').values_list('archivemembership__receipt_id', flat=True).distinct()[:10])
                for rid in receipt_ids:
                    receipt = ArchiveReceipt.objects.get(pk=rid, organisation=org)
                    rows = list(candidates.filter(archivemembership__receipt=receipt).select_related('asset').order_by('pk').select_for_update(of=('self',))[:1000])
                    if not rows: continue
                    require_not_held(client, bucket, receipt.object_key, receipt.object_version)
                    archive_records = verify_remote_records(client, bucket, {'organisation':oid,'key':receipt.object_key,'version':receipt.object_version,'digest':receipt.digest,'previous':receipt.previous,'retain_until':receipt.retain_until,'event_count':receipt.event_count}, key, now)
                    require_matching_records(archive_records, (event_record(event) for event in rows))
                    ids = [event.pk for event in rows]
                    if Delivery.objects.filter(event_id__in=ids).exists() or Alert.objects.filter(event_id__in=ids).exists():
                        raise ValueError('Event eligibility changed')
                    require_not_held(client, bucket, receipt.object_key, receipt.object_version)
                    Event.objects.filter(pk__in=ids, asset__organisation=org).delete()
                    audit(org,'maintenance','retention_purge',f'{len(ids)} remotely verified archived events')
                    purged += len(ids)
            if purged: write(f'{oid}: purged {purged} events')
        except Exception as exc:
            failures += 1
            error(f'{oid}: retention transaction rolled back ({type(exc).__name__})')
    if failures: raise RuntimeError('One or more retention transactions failed')
