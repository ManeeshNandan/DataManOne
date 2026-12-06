import json,os
from pathlib import Path
from django.core.management.base import BaseCommand,CommandError
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from dam.models import Organisation
from enterprise.worm import store
from enterprise.archive import load_archive
class Command(BaseCommand):
    help='Verify and upload an audit archive to preconfigured S3 Object Lock. Never purges source.'
    def add_arguments(self,p):p.add_argument('--org',type=int,required=True);p.add_argument('--archive',required=True);p.add_argument('--key',required=True);p.add_argument('--days',type=int,required=True)
    def handle(self,*a,**o):
        import boto3
        from urllib.parse import urlsplit
        from dam.services import audit
        try:
            org=Organisation.objects.get(pk=o['org']);endpoint=os.getenv('DMO_WORM_ENDPOINT') or None
            if endpoint and urlsplit(endpoint).scheme!='https':raise ValueError('HTTPS required')
            archive=Path(o['archive']);
            if archive.stat().st_size>100*1024*1024:raise ValueError('Archive exceeds configured bound')
            client=boto3.client('s3',endpoint_url=endpoint,verify=os.getenv('DMO_WORM_CA') or True)
            result=store(client,os.environ['DMO_WORM_BUCKET'],load_archive(archive),load_pem_public_key(Path(o['key']).read_bytes()),max(o['days'],org.retention_days),org.pk,org.legal_hold)
            audit(org,'archive_service','worm_stored',result['digest']);self.stdout.write(json.dumps(result))
        except Exception as e:raise CommandError('WORM upload failed: '+type(e).__name__) from e
