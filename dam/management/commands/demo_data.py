import uuid
from django.core.management.base import BaseCommand, CommandError
from django.conf import settings
from django.utils import timezone
from dam.models import Organisation, Asset, Agent, Event, Control
from dam.services import issue_token, seed_policies, ingest
class Command(BaseCommand):
    help='Create an explicitly labelled synthetic lab dataset (development only).'
    def handle(self,*args,**options):
        if not settings.DEBUG: raise CommandError('Demo requires DMO_DEBUG=1')
        org,_=Organisation.objects.get_or_create(name='DataManOne Demo Lab'); seed_policies(org)
        asset,_=Asset.objects.get_or_create(organisation=org,name='Synthetic PostgreSQL',defaults={'engine':'postgresql','environment':'demo'})
        token,digest=issue_token(); agent=Agent.objects.create(asset=asset,name='Synthetic collector',token_hash=digest,active=False)
        sample=[('SELECT',200),('SELECT',15000),('DROP TABLE',None),('LOGIN',None),('GRANT',None)]
        events=[{'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':op,'rows':rows,'db_user':'demo_user','database':'demo_db','object_name':'public.example' if op!='LOGIN' else '', 'client_ip':'192.0.2.10','status':'failed' if op=='LOGIN' else 'unknown'} for op,rows in sample]
        ingest(agent,events)
        Control.objects.get_or_create(organisation=org,framework='Internal security baseline',reference='AUD-01',defaults={'title':'Review access audit coverage'})
        self.stdout.write('Synthetic lab events created; no production DB contacted.')
