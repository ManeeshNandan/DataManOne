import json,uuid
from datetime import timedelta
from django.contrib.auth import get_user_model
from django.test import TestCase,override_settings
from django.utils import timezone
from django.core.exceptions import PermissionDenied
from .models import Organisation,Membership,Asset,Agent,AccessReview,MetadataSnapshot,Honeytoken,Alert,Event,Policy,PolicyRevision
from .services import issue_token,ingest
from governance.services import capture,decide,revision

@override_settings(SECURE_SSL_REDIRECT=False,PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
class GovernanceIntegration(TestCase):
    def setUp(self):
        self.org=Organisation.objects.create(name='Org A');self.other=Organisation.objects.create(name='Org B');self.asset=Asset.objects.create(organisation=self.org,name='A',engine='postgresql');self.other_asset=Asset.objects.create(organisation=self.other,name='B',engine='postgresql');self.admin=get_user_model().objects.create_user(username='admin-a');self.analyst=get_user_model().objects.create_user(username='analyst-a');Membership.objects.create(organisation=self.org,user=self.admin,role='admin');Membership.objects.create(organisation=self.org,user=self.analyst,role='analyst');self.token,digest=issue_token();self.agent=Agent.objects.create(asset=self.asset,name='agent',token_hash=digest)
    def test_review_separation(self):
        row=AccessReview.objects.create(asset=self.asset,account='role1',requested_access='SELECT',justification='review',expires_at=timezone.now()+timedelta(hours=1),requested_by=self.analyst)
        with self.assertRaises(PermissionDenied):decide(self.org,row.pk,self.analyst,True,'')
        with self.assertRaises(PermissionDenied):decide(self.other,row.pk,self.admin,True,'')
        self.assertEqual(decide(self.org,row.pk,self.admin,True,'approved').state,'approved')
    def test_snapshot_tenant(self):
        payload={'database':'lab','kind':'schema','captured_at':timezone.now().isoformat(),'complete':True,'records':[['a','b','int','NO']]};self.assertTrue(capture(self.agent,payload)['created']);self.assertFalse(capture(self.agent,payload)['created']);self.client.force_login(self.analyst);self.assertEqual(self.client.get('/governance/snapshots/').status_code,200)
        row=MetadataSnapshot.objects.create(asset=self.other_asset,database='lab',kind='schema',captured_at=timezone.now(),complete=True,digest='x'*64);self.assertEqual(self.client.get(f'/governance/snapshots/{row.pk}/').status_code,404)
    def test_honeytoken_and_revision(self):
        Honeytoken.objects.create(asset=self.asset,database='lab',object_name='public.decoy');event={'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT','database':'lab','object_name':'public.decoy'};ingest(self.agent,[event]);self.assertTrue(Alert.objects.filter(rule_key='governance:honeytoken').exists());self.assertEqual(Event.objects.get().risk,100)
        p=Policy.objects.create(organisation=self.org,name='Review',operation='SELECT');self.assertEqual(revision(p,self.admin).configuration['operation'],'SELECT')
