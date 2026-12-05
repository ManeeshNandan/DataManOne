import json,os
from pathlib import Path
from django.core.management.base import BaseCommand,CommandError
from django.core.serializers.json import DjangoJSONEncoder
from dam.models import Organisation,Event
from enterprise.archive import seal,verify,canonical
from cryptography.hazmat.primitives.serialization import load_pem_private_key,load_pem_public_key
class Command(BaseCommand):
    help='Export a bounded signed audit batch or verify an archive. Does not delete source records.'
    def add_arguments(self,p):
        p.add_argument('--org',type=int);p.add_argument('--after',type=int,default=0);p.add_argument('--limit',type=int,default=10000);p.add_argument('--previous',default='');p.add_argument('--output');p.add_argument('--verify');p.add_argument('--key',required=True,help='PEM private signing key or public verification key file')
    def handle(self,*a,**o):
        try:
            key=Path(o['key']).read_bytes()
            if o['verify']:
                bundle=json.loads(Path(o['verify']).read_text());digest=verify(bundle,load_pem_public_key(key),o['previous'] or None,str(o['org']) if o['org'] else None);self.stdout.write('Verified '+digest);return
            if not o['org'] or not o['output'] or not 1<=o['limit']<=100000 or o['after']<0:raise ValueError('Specify org, output and valid limits')
            Organisation.objects.get(pk=o['org'])
            fields=('id','asset_id','source_id','occurred_at','received_at','database','db_user','app','client_ip','session','operation','object_name','status','rows','duration_ms','fingerprint','risk')
            rows=list(Event.objects.filter(asset__organisation_id=o['org'],pk__gt=o['after']).order_by('pk').values(*fields)[:o['limit']]);rows=json.loads(json.dumps(rows,cls=DjangoJSONEncoder));bundle=seal(rows,load_pem_private_key(key,password=None),str(o['org']),o['previous']);
            fd=os.open(o['output'],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as f:f.write(canonical(bundle));f.flush();os.fsync(f.fileno())
            self.stdout.write(f"Archived {len(rows)} events; last={rows[-1]['id'] if rows else o['after']}; sha256={bundle['sha256']}")
        except Exception as e:raise CommandError(f'Archive failed: {type(e).__name__}') from e
