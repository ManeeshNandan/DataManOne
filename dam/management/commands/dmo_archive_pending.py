"""Archive by unmarked event identity rather than a high-water PK cursor."""
import json,os
from pathlib import Path
from datetime import datetime
from urllib.parse import urlsplit
from django.core.management.base import BaseCommand,CommandError
from django.core.serializers.json import DjangoJSONEncoder
from django.db import transaction
from dam.models import Organisation,Event,ArchiveReceipt,ArchiveMembership
from dam.services import audit
from enterprise.archive import seal
from enterprise.worm import store
from cryptography.hazmat.primitives.serialization import load_pem_private_key
class Command(BaseCommand):
    help='Seal a bounded batch of unarchived events and store a verified immutable version before recording receipt.'
    def add_arguments(self,p):
        p.add_argument('--org',type=int,required=True);p.add_argument('--key',required=True);p.add_argument('--limit',type=int,default=1000);p.add_argument('--days',type=int,default=365)
    def handle(self,*a,**o):
        import boto3
        try:
            if not 1<=o['limit']<=10000:raise ValueError('Invalid batch size')
            endpoint=os.getenv('DMO_WORM_ENDPOINT') or None
            if endpoint and urlsplit(endpoint).scheme!='https':raise ValueError('HTTPS required')
            client=boto3.client('s3',endpoint_url=endpoint,verify=os.getenv('DMO_WORM_CA') or True)
            signing=load_pem_private_key(Path(o['key']).read_bytes(),password=None)
            with transaction.atomic():
                org=Organisation.objects.select_for_update().get(pk=o['org']);previous=ArchiveReceipt.objects.filter(organisation=org).order_by('-pk').first()
                # Never skip a late-committing transaction due to PK allocation order.
                events=list(Event.objects.filter(asset__organisation=org,archivemembership__isnull=True).select_related('asset').order_by('pk')[:o['limit']])
                if not events:self.stdout.write('No pending events.');return
                fields=('id','source_id','occurred_at','received_at','database','db_user','app','client_ip','session','operation','object_name','status','rows','duration_ms','fingerprint','risk')
                records=[{**{f:getattr(e,f) for f in fields},'asset_id':e.asset.public_id} for e in events];records=json.loads(json.dumps(records,cls=DjangoJSONEncoder));bundle=seal(records,signing,str(org.pk),previous.digest if previous else '')
                result=store(client,os.environ['DMO_WORM_BUCKET'],bundle,signing.public_key(),max(o['days'],org.retention_days),org.pk,org.legal_hold)
                receipt=ArchiveReceipt.objects.create(organisation=org,digest=result['digest'],previous=previous.digest if previous else '',object_key=result['key'],object_version=result['version'],retain_until=datetime.fromisoformat(result['retain_until']),event_count=len(events))
                ArchiveMembership.objects.bulk_create([ArchiveMembership(event=e,receipt=receipt,source_id=e.source_id,asset_public_id=e.asset.public_id) for e in events]);audit(org,'archive_service','worm_batch_committed',receipt.digest)
            self.stdout.write(f'Archived {len(events)} events, receipt {receipt.pk}')
        except Exception as e:raise CommandError('Archive failed; source retained: '+type(e).__name__) from e
