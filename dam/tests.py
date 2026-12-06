import json, uuid
from django.test import TransactionTestCase, override_settings
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone
from .models import Organisation, Membership, Asset, Agent, Event, Alert
from .services import issue_token, seed_policies

@override_settings(SECURE_SSL_REDIRECT=False,PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
class PortalTests(TransactionTestCase):
    # Report workers select PostgreSQL isolation level in an outermost transaction.
    # TestCase wraps methods in transactions and cannot reproduce this contract.
    def setUp(self):
        self.a=Organisation.objects.create(name='A'); self.b=Organisation.objects.create(name='B')
        self.user=get_user_model().objects.create_user(username='analyst',password='only-for-test-123');Membership.objects.create(organisation=self.a,user=self.user,role='analyst')
        self.asset=Asset.objects.create(organisation=self.a,name='Lab A',engine='postgresql');self.other=Asset.objects.create(organisation=self.b,name='Secret B',engine='postgresql')
        token,digest=issue_token();self.token=token;self.agent=Agent.objects.create(asset=self.asset,name='collector',token_hash=digest);seed_policies(self.a)
    def send(self,body,token=None): return self.client.post('/api/v1/collector/events/',json.dumps(body),content_type='application/json',HTTP_AUTHORIZATION='Bearer '+(token or self.token))
    def event(self): return {'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'DROP TABLE','object_name':'public.test'}
    def test_ingestion_idempotency(self):
        e=self.event(); self.assertEqual(self.send([e]).json(),{'accepted':1,'duplicates':0});self.assertEqual(self.send([e]).json(),{'accepted':0,'duplicates':1});self.assertEqual(Event.objects.count(),1);self.assertEqual(Alert.objects.count(),1)
    def test_token_and_payload_validation(self):
        self.assertEqual(self.send([self.event()],'bad').status_code,401);self.assertEqual(self.send([{**self.event(),'query':'secret'}]).status_code,400);self.assertFalse(Event.objects.exists())
    def test_tenant_isolation(self):
        self.client.force_login(self.user); self.assertContains(self.client.get(reverse('listing',args=['assets'])),'Lab A');self.assertNotContains(self.client.get(reverse('listing',args=['assets'])),'Secret B');self.assertEqual(self.client.post(reverse('switch'),{'org':self.b.pk}).status_code,404)
    def test_analyst_permissions(self):
        self.client.force_login(self.user); self.assertEqual(self.client.get(reverse('create',args=['policies'])).status_code,403);self.assertEqual(self.client.get(reverse('dashboard')).status_code,200)

    def test_enterprise_export_scope(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse('enterprise_export',args=['activity','xlsx'])).status_code,200)
        self.assertEqual(self.client.get(reverse('enterprise_export',args=['activity','pdf'])).status_code,200)
        self.assertEqual(self.client.get(reverse('protection')).status_code,403)

    def test_delivery_outbox_idempotent(self):
        import os
        from unittest.mock import patch
        from .models import Delivery
        from enterprise.dispatch import drain
        with patch.dict(os.environ,{'DMO_SINKS':'syslog'}):
            e=self.event();self.send([e]);self.send([e]);self.assertEqual(Delivery.objects.count(),1)
            with patch('enterprise.dispatch.deliver',side_effect=RuntimeError('offline')):self.assertEqual(drain(1),1)
            item=Delivery.objects.get();self.assertEqual(item.attempts,1);self.assertIsNone(item.delivered_at)
            Delivery.objects.update(next_attempt=timezone.now())
            with patch('enterprise.dispatch.deliver'):self.assertEqual(drain(1),1)
            self.assertIsNotNone(Delivery.objects.get().delivered_at)

    def test_outbox_transaction_boundary_and_worker_interruption(self):
        from django.db import transaction
        from unittest.mock import patch
        from .models import Delivery
        from enterprise.dispatch import drain
        with patch.dict('os.environ',{'DMO_SINKS':'syslog'}):
            self.send([self.event()])
            with patch('enterprise.dispatch.deliver') as send:
                with transaction.atomic():
                    with self.assertRaises(RuntimeError):drain(1)
                send.assert_not_called()
            with patch('enterprise.dispatch.deliver',side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):drain(1)
            item=Delivery.objects.get()
            self.assertIsNone(item.delivered_at)
            self.assertEqual(item.attempts,0)
            with patch('enterprise.dispatch.deliver') as send:
                self.assertEqual(drain(1),1)
                self.assertEqual(drain(1),0)
                send.assert_called_once()

    def test_outbox_retry_saturation(self):
        from unittest.mock import patch
        from .models import Delivery
        from enterprise.dispatch import drain
        with patch.dict('os.environ',{'DMO_SINKS':'syslog'}):
            self.send([self.event()])
            Delivery.objects.update(attempts=2147483647)
            with patch('enterprise.dispatch.deliver',side_effect=RuntimeError('offline')):
                self.assertEqual(drain(1),1)
                self.assertEqual(drain(1),0)
            item=Delivery.objects.get()
            self.assertEqual(item.attempts,2147483647)
            self.assertIsNone(item.delivered_at)
            self.assertGreater(item.next_attempt,timezone.now())

    def test_outbox_postgres_skip_locked(self):
        from concurrent.futures import ThreadPoolExecutor
        from django.db import connection, connections, transaction
        from unittest.mock import patch
        from .models import Delivery
        from enterprise.dispatch import drain
        if not connection.features.has_select_for_update_skip_locked:
            self.skipTest('Requires PostgreSQL SKIP LOCKED')
        def worker():
            try:return drain(1)
            finally:connections.close_all()
        with patch.dict('os.environ',{'DMO_SINKS':'syslog'}):
            self.send([self.event(),self.event()])
            first,second=list(Delivery.objects.order_by('next_attempt','pk'))
            with ThreadPoolExecutor(max_workers=1) as pool, patch('enterprise.dispatch.deliver') as send:
                with transaction.atomic():
                    Delivery.objects.select_for_update().get(pk=first.pk)
                    self.assertEqual(pool.submit(worker).result(timeout=10),1)
                    self.assertIsNotNone(Delivery.objects.get(pk=second.pk).delivered_at)
                    self.assertIsNone(Delivery.objects.get(pk=first.pk).delivered_at)
                self.assertEqual(drain(1),1)
                self.assertEqual(drain(1),0)
                self.assertEqual(send.call_count,2)
                self.assertNotEqual(send.call_args_list[0].args[1]['event_id'],send.call_args_list[1].args[1]['event_id'])

    def test_v04_assistant_and_lineage_tenant_scope(self):
        from .models import MetadataSnapshot
        own=MetadataSnapshot.objects.create(asset=self.asset,database='lab',kind='dependencies',captured_at=timezone.now(),complete=True,digest='1'*64,records=[['public.v','public.t','view']])
        other=MetadataSnapshot.objects.create(asset=self.other,database='secret',kind='dependencies',captured_at=timezone.now(),complete=True,digest='2'*64,records=[['private.v','private.t','view']])
        self.client.force_login(self.user)
        self.assertContains(self.client.get(reverse('lineage'),{'snapshot':own.pk}),'public.v')
        self.assertEqual(self.client.get(reverse('lineage'),{'snapshot':other.pk}).status_code,404)
        self.assertEqual(self.client.get(reverse('assistant'),{'q':'failed logins and last 24 hours'}).status_code,200)

    def test_v04_identity_challenge_consumed_once(self):
        from governance.identity import begin,consume
        from .models import IdentityChallenge
        state=begin('oidc','binding',{'nonce':'test'})
        with self.assertRaises(ValueError):consume('oidc',state,'wrong')
        self.assertEqual(consume('oidc',state,'binding'),{'nonce':'test'})
        with self.assertRaises(IdentityChallenge.DoesNotExist):consume('oidc',state,'binding')

    def test_v05_report_scope_and_download(self):
        from dam.models import ReportJob
        from operations.report_jobs import process_one
        from django.contrib.auth import get_user_model
        from openpyxl import load_workbook
        from io import BytesIO
        self.send([self.event()]);self.client.force_login(self.user)
        self.assertEqual(self.client.post(reverse('report_jobs'),{'section':'activity','format':'xlsx','days':7,'cadence':'once'}).status_code,302)
        job=ReportJob.objects.get();self.assertTrue(process_one());job.refresh_from_db();self.assertEqual(job.state,'ready');self.assertEqual(job.row_count,1)
        url=reverse('report_download',args=[job.public_id]);res=self.client.get(url);self.assertEqual(res.status_code,200)
        wb=load_workbook(BytesIO(res.content),read_only=True);rows=list(wb.active.values);wb.close();self.assertEqual(len(rows),2);self.assertIn('Lab A',rows[1])
        other=get_user_model().objects.create_user(username='otherreport');Membership.objects.create(organisation=self.a,user=other,role='analyst');self.client.force_login(other);self.assertEqual(self.client.get(url).status_code,404)
        self.client.force_login(self.user);Membership.objects.filter(organisation=self.a,user=self.user).update(role='viewer');self.assertEqual(self.client.get(url).status_code,403)

    def test_v05_schedules_and_hold(self):
        from dam.models import ReportJob,ReportSchedule
        from operations.report_jobs import schedule_due,process_one,expire_reports
        from datetime import timedelta
        self.client.force_login(self.user)
        self.assertEqual(self.client.post(reverse('report_jobs'),{'section':'activity','format':'pdf','days':7,'cadence':'1'}).status_code,302)
        self.assertEqual(schedule_due(),1);self.assertEqual(schedule_due(),0);self.assertTrue(process_one())
        job=ReportJob.objects.get();self.assertEqual(job.state,'ready');ReportJob.objects.filter(pk=job.pk).update(expires_at=timezone.now()-timedelta(days=1))
        self.a.legal_hold=True;self.a.save();self.assertEqual(expire_reports(),0)
        self.a.legal_hold=False;self.a.save();self.assertEqual(expire_reports(),1);job.refresh_from_db();self.assertIsNone(job.artifact)

    def test_v07_persistent_online_baseline_and_late_event(self):
        from dam.models import AddonSetting,OnlineBaseline
        from datetime import timedelta
        AddonSetting.objects.create(organisation=self.a,key='online_volume',enabled=True)
        start=timezone.now()-timedelta(hours=1)
        def event(i,rows=100):
            return {**self.event(),'operation':'SELECT','status':'success','rows':rows,'db_user':'reader','database':'lab','occurred_at':(start+timedelta(seconds=i)).isoformat()}
        events=[event(i) for i in range(30)]
        self.assertEqual(self.send(events).json()['accepted'],30)
        self.assertEqual(self.send(events).json()['duplicates'],30)
        self.assertEqual(OnlineBaseline.objects.get(asset=self.asset).state['samples'],30)
        self.assertEqual(self.send([event(31,100000)]).json()['accepted'],1)
        self.assertTrue(Alert.objects.filter(asset=self.asset,rule_key='addon:online').exists())
        self.send([event(15)])
        self.assertEqual(OnlineBaseline.objects.get(asset=self.asset).state['samples'],30)
        self.assertFalse(OnlineBaseline.objects.filter(asset=self.other).exists())

    def test_v07_column_lineage_tenant_scope(self):
        from dam.models import MetadataSnapshot
        records=[['public.child.id','public.parent.id','foreign_key_column']]
        own=MetadataSnapshot.objects.create(asset=self.asset,database='lab',kind='column_dependencies',captured_at=timezone.now(),complete=True,digest='3'*64,records=records)
        other=MetadataSnapshot.objects.create(asset=self.other,database='secret',kind='column_dependencies',captured_at=timezone.now(),complete=True,digest='4'*64,records=records)
        self.client.force_login(self.user)
        self.assertContains(self.client.get(reverse('lineage'),{'snapshot':own.pk}),'public.parent.id')
        self.assertEqual(self.client.get(reverse('lineage'),{'snapshot':other.pk}).status_code,404)

    def test_v08_ai_preview_and_tenant_scope(self):
        import os
        from unittest.mock import patch
        self.client.force_login(self.user)
        self.send([{**self.event(),'operation':'SELECT','object_name':'public.own'}])
        other_agent=Agent.objects.create(asset=self.other,name='other',token_hash='other')
        Event.objects.create(asset=self.other,agent=other_agent,source_id=uuid.uuid4(),occurred_at=timezone.now(),operation='SELECT',object_name='private.secret')
        with patch.dict(os.environ,{'DMO_LOCAL_AI':'1','DMO_AI_MODEL':'test'}),patch('governance.v08_views.translate',return_value={'operation':'SELECT','hours':24}):
            response=self.client.post(reverse('local_ai'),{'action':'translate','question':'select events'})
            self.assertContains(response,'Review search filters');self.assertNotContains(response,'public.own')
            response=self.client.post(reverse('local_ai'),{'action':'search','filters':json.dumps({'operation':'SELECT','hours':24})})
            self.assertContains(response,'public.own');self.assertNotContains(response,'private.secret')
            response=self.client.post(reverse('local_ai'),{'action':'search','filters':json.dumps({'asset__organisation':self.b.pk})})
            self.assertContains(response,'Request rejected');self.assertNotContains(response,'private.secret')
            Membership.objects.filter(organisation=self.a,user=self.user).update(role='viewer')
            self.assertEqual(self.client.get(reverse('local_ai')).status_code,403)

    def test_v08_model_reset_scope(self):
        from dam.models import OnlineBaseline,AuditEntry
        own=OnlineBaseline.objects.create(asset=self.asset,stream_key='a'*64)
        other=OnlineBaseline.objects.create(asset=self.other,stream_key='b'*64)
        self.client.force_login(self.user)
        url=reverse('model_lifecycle')
        self.assertEqual(self.client.get(url).status_code,403)
        Membership.objects.filter(organisation=self.a,user=self.user).update(role='admin')
        self.assertContains(self.client.get(url),'Lab A');self.assertNotContains(self.client.get(url),'Secret B')
        self.assertEqual(self.client.post(url,{'asset':str(self.other.public_id),'confirm':'RESET'}).status_code,404)
        self.assertEqual(self.client.post(url,{'asset':str(self.asset.public_id),'confirm':'no'}).status_code,403)
        self.assertEqual(self.client.post(url,{'asset':str(self.asset.public_id),'confirm':'RESET'}).status_code,302)
        self.assertFalse(OnlineBaseline.objects.filter(pk=own.pk).exists());self.assertTrue(OnlineBaseline.objects.filter(pk=other.pk).exists())
        self.assertTrue(AuditEntry.objects.filter(organisation=self.a,action='online_baseline_reset').exists())

    def test_v09_readiness_and_retention_plan(self):
        from django.core.management import call_command
        from io import StringIO
        from datetime import timedelta
        self.assertEqual(self.client.get('/health/ready/').status_code,200)
        self.send([self.event()])
        Event.objects.filter(asset=self.asset).update(occurred_at=timezone.now()-timedelta(days=3651))
        out=StringIO();call_command('dmo_retention_plan',org=self.a.pk,stdout=out)
        plan=json.loads(out.getvalue());self.assertEqual(plan['expired'],1);self.assertEqual(plan['candidate_local_only'],0)
        self.assertTrue(Event.objects.filter(asset=self.asset).exists())

    def test_rc1_ambiguous_json_rejected(self):
        response=self.client.post('/api/v1/collector/events/',b'[{"operation":"SELECT","operation":"DROP TABLE"}]',content_type='application/json',HTTP_AUTHORIZATION='Bearer '+self.token)
        self.assertEqual(response.status_code,400)
        self.assertFalse(Event.objects.exists())
        self.assertIn('no-store',response['Cache-Control'])

    def test_rc1_private_cache_and_heartbeat(self):
        self.client.force_login(self.user)
        response=self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code,200)
        self.assertIn('private',response['Cache-Control'])
        self.assertIn('no-store',response['Cache-Control'])
        response=self.client.post('/api/v1/collector/heartbeat/',b'{"unexpected":true}',content_type='application/json',HTTP_AUTHORIZATION='Bearer '+self.token)
        self.assertEqual(response.status_code,400)
        response=self.client.post('/api/v1/collector/heartbeat/',b'{}',content_type='application/json',HTTP_AUTHORIZATION='Bearer '+self.token)
        self.assertEqual(response.status_code,200)

    def test_rc2_mfa_reauthentication_invalidates_assurance(self):
        import os
        from unittest.mock import patch
        from governance.session_security import mark_verified
        self.client.force_login(self.user)
        session=self.client.session;mark_verified(session,self.user.pk);session.save()
        with patch.dict(os.environ,{'DMO_LOCAL_MFA':'1'}):
            self.assertEqual(self.client.get(reverse('dashboard')).status_code,200)
            self.client.force_login(self.user)
            response=self.client.get(reverse('dashboard'))
            self.assertRedirects(response,reverse('local_mfa'),fetch_redirect_response=False)
            self.assertIn('no-store',response['Cache-Control'])
            self.assertEqual(response['X-Frame-Options'],'DENY')

    def test_rc2_invalid_inventory_rejected_before_writes(self):
        from .models import Classification
        response=self.client.post('/api/v1/collector/inventory/',json.dumps({'database':'lab','columns':[{'table':'patients','column':'mobile_number'},{'table':'bad\x00','column':'id'}]}),content_type='application/json',HTTP_AUTHORIZATION='Bearer '+self.token)
        self.assertEqual(response.status_code,400)
        self.assertFalse(Classification.objects.exists())

    def test_rc3_viewer_dashboard_only(self):
        Membership.objects.filter(organisation=self.a,user=self.user).update(role='viewer')
        self.client.force_login(self.user)
        response=self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code,200)
        self.assertNotContains(response,'Activity explorer')
        for url in [reverse('listing',args=[section]) for section in ['activity','assets','audit','members','settings','classification']] + [reverse(name) for name in ['addons','snapshots','access_reviews','health','lineage','assistant','report_jobs']]:
            with self.subTest(url=url):self.assertEqual(self.client.get(url).status_code,403)
        self.assertEqual(self.client.post(reverse('gateway_query',args=['approved']),{},content_type='application/json').status_code,403)

    def test_rc3_bad_identifiers(self):
        self.client.force_login(self.user)
        for value in ['invalid','0','-1','9223372036854775808','9'*100]:
            self.assertEqual(self.client.post(reverse('switch'),{'org':value}).status_code,400)
            self.assertEqual(self.client.get(reverse('lineage'),{'snapshot':value}).status_code,403)

    def test_rc3_duplicate_member_conflict(self):
        from django.contrib.auth import get_user_model
        from dam.models import AuditEntry
        admin=get_user_model().objects.create_superuser(username='platform')
        self.client.force_login(admin)
        before=AuditEntry.objects.count()
        response=self.client.post(reverse('create',args=['members']),{'user':self.user.pk,'role':'analyst'})
        self.assertContains(response,'conflicts with an existing record')
        self.assertEqual(Membership.objects.filter(organisation=self.a,user=self.user).count(),1)
        self.assertEqual(AuditEntry.objects.count(),before)

    def test_rc3_gateway_rejects_ambiguous_payload(self):
        from unittest.mock import patch
        self.client.force_login(self.user)
        with patch('enterprise.query_gateway.configured_queries') as catalogue,patch('enterprise.query_gateway.execute') as execute:
            response=self.client.post(reverse('gateway_query',args=['approved']),b'{"id":1,"id":2}',content_type='application/json')
            self.assertEqual(response.status_code,400)
            catalogue.assert_not_called();execute.assert_not_called()

    def test_rc3_report_worker_rejects_nested_transaction(self):
        from django.db import transaction
        from operations.report_jobs import process_one
        with transaction.atomic(),self.assertRaises(RuntimeError):process_one()

    def test_rc3_metrics_nonascii_token(self):
        import os
        from unittest.mock import patch
        with patch.dict(os.environ,{'DMO_METRICS_TOKEN':'a'*32}):
            self.assertEqual(self.client.get('/health/metrics/',HTTP_AUTHORIZATION='Bearer é').status_code,403)

    def test_rc3_portal_read_routes(self):
        self.client.force_login(self.user)
        from dam.views import CONFIG
        for section in CONFIG:
            with self.subTest(section=section):
                self.assertEqual(self.client.get(reverse('listing',args=[section])).status_code,200)
        for name in ['addons','snapshots','access_reviews','health','lineage','assistant','report_jobs','simulator','local_ai']:
            with self.subTest(name=name):self.assertEqual(self.client.get(reverse(name)).status_code,200)

class RetentionCoordinationTests(TransactionTestCase):
    """Database-backed integration tests; actual object-store I/O is mocked."""
    def setUp(self):
        from datetime import timedelta
        from .models import ArchiveReceipt, ArchiveMembership, Delivery
        self.org=Organisation.objects.create(name='Retention lab',retention_days=30)
        self.asset=Asset.objects.create(organisation=self.org,name='Lab',engine='postgresql')
        _,digest=issue_token();self.agent=Agent.objects.create(asset=self.asset,name='Collector',token_hash=digest)
        now=timezone.now()
        self.event=Event.objects.create(asset=self.asset,agent=self.agent,source_id=uuid.uuid4(),occurred_at=now-timedelta(days=40),operation='SELECT')
        self.receipt=ArchiveReceipt.objects.create(organisation=self.org,digest='a'*64,object_key=f'audit/{self.org.pk}/'+('a'*64)+'.json',object_version='v1',retain_until=now+timedelta(days=90),event_count=1)
        ArchiveMembership.objects.create(event=self.event,receipt=self.receipt,asset_public_id=self.asset.public_id,source_id=self.event.source_id)
        self.delivery=Delivery.objects.create(event=self.event,sink='kafka',delivered_at=now-timedelta(days=39))

    def test_pending_delivery_and_hold_block_plan(self):
        import os
        from unittest.mock import patch
        from operations.distributed_retention import plan
        with patch.dict(os.environ,{'DMO_RETENTION_DEPLOYMENT':'test-lab'}):
            self.assertEqual(len(plan(self.org.pk)['events']),1)
            self.delivery.delivered_at=None;self.delivery.save(update_fields=['delivered_at'])
            with self.assertRaises(ValueError):plan(self.org.pk)
            self.delivery.delivered_at=timezone.now();self.delivery.save(update_fields=['delivered_at'])
            self.org.legal_hold=True;self.org.save(update_fields=['legal_hold'])
            with self.assertRaises(ValueError):plan(self.org.pk)

    def test_plan_excludes_alert_linked_event(self):
        import os
        from unittest.mock import patch
        from operations.distributed_retention import plan
        Alert.objects.create(asset=self.asset,event=self.event,rule_key='test',title='Evidence',severity='high')
        with patch.dict(os.environ,{'DMO_RETENTION_DEPLOYMENT':'test-lab'}):
            with self.assertRaises(ValueError):plan(self.org.pk)

    def test_reconciliation_dry_run_commit_and_dedup(self):
        import os
        from unittest.mock import patch, MagicMock
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from enterprise.retention_coordination import attest, approve
        from operations.distributed_retention import plan,reconcile
        from operations.archive_records import event_record
        from .models import RetentionDecision, ArchiveMembership, Delivery
        from .services import ingest
        c=Ed25519PrivateKey.generate();s=Ed25519PrivateKey.generate()
        with patch.dict(os.environ,{'DMO_RETENTION_DEPLOYMENT':'test-lab','DMO_SINKS':''}):
            p=plan(self.org.pk);a={'kafka':attest(p,'kafka','review-kafka',s)};approval=approve(p,'policy-review',c,a)
            with patch('operations.distributed_retention.execution_enabled'),patch('operations.distributed_retention.trusted_keys',return_value=(c.public_key(),{'kafka':s.public_key()})),patch('operations.distributed_retention.storage',return_value=(MagicMock(),'bucket',None)),patch('operations.distributed_retention.require_not_held'),patch('operations.distributed_retention.verify_remote_records',return_value={(str(self.asset.public_id),str(self.event.source_id)):event_record(self.event)}) as remote:
                signed=event_record(self.event)
                remote.return_value={(str(self.asset.public_id),str(self.event.source_id)):{**signed,'operation':'INSERT'}}
                with self.assertRaises(ValueError):reconcile(p,approval,a,apply=True)
                self.assertTrue(Event.objects.filter(pk=self.event.pk).exists());self.assertEqual(RetentionDecision.objects.count(),0)
                remote.return_value={(str(self.asset.public_id),str(self.event.source_id)):signed}
                self.assertFalse(reconcile(p,approval,a)['applied']);self.assertTrue(Event.objects.filter(pk=self.event.pk).exists())
                self.assertTrue(reconcile(p,approval,a,apply=True)['applied']);self.assertFalse(Event.objects.filter(pk=self.event.pk).exists());self.assertEqual(RetentionDecision.objects.count(),1);self.assertEqual(Delivery.objects.count(),0)
                self.assertTrue(ArchiveMembership.objects.filter(source_id=self.event.source_id,event__isnull=True).exists())
                self.assertEqual(ingest(self.agent,[{'source_id':str(self.event.source_id),'occurred_at':self.event.occurred_at.isoformat(),'operation':'SELECT'}]),{'accepted':0,'duplicates':1})
                with self.assertRaises(ValueError):reconcile(p,approval,a,apply=True)

    def test_hold_survives_remote_failure(self):
        from django.core.management import call_command, CommandError
        from unittest.mock import patch
        with patch('operations.distributed_retention.storage',side_effect=RuntimeError('offline')):
            with self.assertRaises(CommandError):call_command('dmo_legal_hold',org=self.org.pk)
        self.org.refresh_from_db();self.assertTrue(self.org.legal_hold)

@override_settings(SECURE_SSL_REDIRECT=False)
class OperationsMonitoringTests(TransactionTestCase):
    def test_protected_aggregate_metrics(self):
        import os
        from unittest.mock import patch
        from operations.monitoring import METRICS
        org=Organisation.objects.create(name='Private tenant name')
        asset=Asset.objects.create(organisation=org,name='Private asset name',engine='postgresql')
        _,digest=issue_token()
        Agent.objects.create(asset=asset,name='Private agent name',token_hash=digest)
        with patch.dict(os.environ,{'DMO_METRICS_TOKEN':'a'*48}):
            self.assertEqual(self.client.get('/health/metrics/').status_code,403)
            res=self.client.get('/health/metrics/',HTTP_AUTHORIZATION='Bearer '+'a'*48)
            self.assertEqual(res.status_code,200)
            text=res.content.decode()
            self.assertIn('dmo_collectors_stale 1\n',text)
            self.assertNotIn('Private',text)
            self.assertEqual(text.count('# TYPE '),len(METRICS))

    def test_readiness_requires_expected_migration(self):
        from django.db import connection
        from django.db.migrations.recorder import MigrationRecorder
        from unittest.mock import patch, MagicMock, PropertyMock
        self.assertEqual(self.client.get('/health/ready/').status_code,200)
        fake=MagicMock();fake.filter.return_value.exists.return_value=False
        with patch.object(MigrationRecorder,'migration_qs',new_callable=PropertyMock,return_value=fake):
            self.assertEqual(self.client.get('/health/ready/').status_code,503)

@override_settings(SECURE_SSL_REDIRECT=False)
class BatchIngestionTests(TransactionTestCase):
    def setUp(self):
        org=Organisation.objects.create(name='Batch lab')
        self.asset=Asset.objects.create(organisation=org,name='Synthetic asset',engine='postgresql')
        self.token,digest=issue_token()
        Agent.objects.create(asset=self.asset,name='Synthetic collector',token_hash=digest)
        seed_policies(org)

    def send(self,events):
        return self.client.post('/api/v1/collector/events/',json.dumps(events),content_type='application/json',HTTP_AUTHORIZATION='Bearer '+self.token)

    def test_batch_config_query_and_idempotency(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from .models import AddonSetting
        AddonSetting.objects.create(organisation=self.asset.organisation,key='volume_anomaly',enabled=False)
        events=[{'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT','rows':1} for _ in range(5)]
        with CaptureQueriesContext(connection) as queries:
            response=self.send(events)
        self.assertEqual(response.json(),{'accepted':5,'duplicates':0})
        self.assertEqual(sum('dam_addonsetting' in q['sql'].lower() for q in queries),1)
        self.assertEqual(self.send(events).json(),{'accepted':0,'duplicates':5})
        self.assertEqual(Event.objects.filter(asset=self.asset).count(),5)

    def test_replay_batch_queries_are_bounded(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        events=[{'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT'} for _ in range(40)]
        self.assertEqual(self.send(events).json(),{'accepted':40,'duplicates':0})
        with CaptureQueriesContext(connection) as queries:
            response=self.send(events)
        self.assertEqual(response.json(),{'accepted':0,'duplicates':40})
        sql=[q['sql'].lower() for q in queries]
        self.assertEqual(sum('from "dam_event"' in q for q in sql),1)
        self.assertEqual(sum('from "dam_archivemembership"' in q for q in sql),1)
        self.assertFalse(any('dam_addonsetting' in q or 'dam_policy' in q for q in sql))
        self.assertEqual(Event.objects.filter(asset=self.asset).count(),40)

    def test_mixed_batch_dedup_is_asset_scoped(self):
        other=Asset.objects.create(organisation=self.asset.organisation,name='Other source',engine='postgresql')
        other_agent=Agent.objects.create(asset=other,name='Other collector',token_hash=issue_token()[1])
        existing={'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT'}
        new={**existing,'source_id':str(uuid.uuid4())}
        foreign={**existing,'source_id':str(uuid.uuid4())}
        Event.objects.create(asset=other,agent=other_agent,source_id=foreign['source_id'],occurred_at=timezone.now(),operation='SELECT')
        self.assertEqual(self.send([existing]).json(),{'accepted':1,'duplicates':0})
        self.assertEqual(self.send([existing,new,new,foreign]).json(),{'accepted':2,'duplicates':2})
        self.assertEqual(Event.objects.filter(asset=self.asset).count(),3)
        self.assertEqual(Event.objects.filter(asset=other).count(),1)

    def test_archive_tombstones_survive_batch_replay(self):
        from .models import ArchiveReceipt, ArchiveMembership
        from datetime import timedelta
        event={'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT'}
        receipt=ArchiveReceipt.objects.create(organisation=self.asset.organisation,digest='e'*64,object_key='lab/archive.json',object_version='v1',retain_until=timezone.now()+timedelta(days=30),event_count=1)
        ArchiveMembership.objects.create(receipt=receipt,asset_public_id=self.asset.public_id,source_id=event['source_id'])
        fresh={**event,'source_id':str(uuid.uuid4())}
        self.assertEqual(self.send([event,fresh,event]).json(),{'accepted':1,'duplicates':2})
        self.assertFalse(Event.objects.filter(asset=self.asset,source_id=event['source_id']).exists())
        self.assertEqual(self.send([event,fresh]).json(),{'accepted':0,'duplicates':2})

    def test_invalid_batch_has_no_partial_writes(self):
        a={'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT'}
        b={**a,'source_id':str(uuid.uuid4()),'rows':-1}
        self.assertEqual(self.send([a,b]).status_code,400)
        self.assertFalse(Event.objects.filter(asset=self.asset).exists())

@override_settings(SECURE_SSL_REDIRECT=False,PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
class MFAProvisioningTests(TransactionTestCase):
    def setUp(self):
        self.user=get_user_model().objects.create_user(username='mfa-lab')
        org=Organisation.objects.create(name='MFA lab')
        Membership.objects.create(organisation=org,user=self.user,role='viewer')

    def test_rc10_unprovisioned_mfa_never_discloses_secret(self):
        import os
        from unittest.mock import patch
        from cryptography.fernet import Fernet
        from dam.models import UserMFA
        from governance.mfa_provisioning import new_secret
        key=Fernet.generate_key();cipher=Fernet(key);secret=new_secret()
        self.client.force_login(self.user)
        with patch.dict(os.environ,{'DMO_LOCAL_MFA':'1','DMO_MFA_KEY':key.decode()}):
            response=self.client.get(reverse('local_mfa'))
            self.assertContains(response,'out-of-band',status_code=403)
            self.assertFalse(UserMFA.objects.filter(user=self.user).exists())
            UserMFA.objects.create(user=self.user,encrypted_secret=cipher.encrypt(secret.encode()).decode())
            response=self.client.get(reverse('local_mfa'))
            self.assertContains(response,'out-of-band',status_code=403)
            self.assertNotContains(response,secret,status_code=403)

    def test_rc10_provisioned_mfa_can_verify(self):
        import os,time
        from unittest.mock import patch
        from cryptography.fernet import Fernet
        from dam.models import UserMFA
        from governance.mfa_provisioning import new_secret,pending_token
        from governance.logic import totp
        key=Fernet.generate_key();cipher=Fernet(key);secret=new_secret()
        UserMFA.objects.create(user=self.user,encrypted_secret=pending_token(cipher,secret))
        self.client.force_login(self.user)
        with patch.dict(os.environ,{'DMO_LOCAL_MFA':'1','DMO_MFA_KEY':key.decode()}):
            self.assertNotContains(self.client.get(reverse('local_mfa')),secret)
            response=self.client.post(reverse('local_mfa'),{'code':totp(secret,int(time.time())//30)})
            self.assertContains(response,'one-time recovery codes')
            self.assertTrue(UserMFA.objects.get(user=self.user).enabled)
            self.assertEqual(self.client.get(reverse('dashboard')).status_code,200)

    def test_rc10_provision_command_refuses_reprovision(self):
        import os,io,tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cryptography.fernet import Fernet
        from django.core.management import call_command, CommandError
        from dam.models import UserMFA
        if os.name!='posix':self.skipTest('POSIX provisioning file')
        key=Fernet.generate_key()
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,{'DMO_LOCAL_MFA':'1','DMO_MFA_KEY':key.decode()}):
            path=Path(d)/'secret';output=io.StringIO()
            with self.assertRaises(CommandError):call_command('dmo_mfa_provision',username=self.user.username,out=str(path),stdout=output)
            call_command('dmo_mfa_provision',username=self.user.username,out=str(path),confirm_identity=True,stdout=output)
            self.assertNotIn(path.read_text().strip(),output.getvalue())
            self.assertFalse(UserMFA.objects.get(user=self.user).enabled)
            with self.assertRaises(CommandError):call_command('dmo_mfa_provision',username=self.user.username,out=str(Path(d)/'second'),confirm_identity=True,stdout=output)
            self.assertFalse((Path(d)/'second').exists())


@override_settings(SECURE_SSL_REDIRECT=False)
class CollectorLifecycleTests(TransactionTestCase):
    def setUp(self):
        self.org=Organisation.objects.create(name='Fleet lab')
        self.other=Organisation.objects.create(name='Foreign fleet')
        self.user=get_user_model().objects.create_user(username='fleet-admin')
        Membership.objects.create(organisation=self.org,user=self.user,role='admin')
        self.asset=Asset.objects.create(organisation=self.org,name='Fleet source',engine='postgresql')
        self.foreign=Asset.objects.create(organisation=self.other,name='Foreign source',engine='postgresql')
        self.token,digest=issue_token()
        self.agent=Agent.objects.create(asset=self.asset,name='Fleet reader',token_hash=digest)
        self.other_agent=Agent.objects.create(asset=self.foreign,name='Foreign reader',token_hash=issue_token()[1])
        self.client.force_login(self.user)

    def heartbeat(self,material):
        return self.client.post(reverse('collector',args=['heartbeat']),b'{}',content_type='application/json',HTTP_AUTHORIZATION='Bearer '+material)

    def test_suspend_resume_requires_new_credential(self):
        self.assertEqual(self.heartbeat(self.token).status_code,200)
        url=reverse('collector_lifecycle',args=[self.agent.public_id])
        self.assertEqual(self.client.get(url).status_code,405)
        self.assertEqual(self.client.post(url,{'action':'suspend'}).status_code,302)
        self.agent.refresh_from_db();self.assertFalse(self.agent.active)
        suspended_digest=self.agent.token_hash
        self.assertEqual(self.heartbeat(self.token).status_code,401)
        self.assertEqual(self.client.post(url,{'action':'suspend'}).status_code,302)
        self.agent.refresh_from_db();self.assertEqual(self.agent.token_hash,suspended_digest)
        response=self.client.post(url,{'action':'resume'})
        self.assertEqual(response.status_code,200)
        directives={part.strip().lower() for part in response['Cache-Control'].split(',')}
        self.assertTrue({'private','no-store','max-age=0','must-revalidate'} <= directives)
        self.assertFalse('public' in directives)
        new_material=response.context['token'];self.agent.refresh_from_db()
        self.assertTrue(self.agent.active);self.assertIsNone(self.agent.last_seen)
        self.assertEqual(self.heartbeat(self.token).status_code,401)
        self.assertEqual(self.heartbeat(new_material).status_code,200)

    def test_scope_and_disabled_asset(self):
        url=reverse('collector_lifecycle',args=[self.other_agent.public_id])
        self.assertEqual(self.client.post(url,{'action':'suspend'}).status_code,404)
        url=reverse('collector_lifecycle',args=[self.agent.public_id])
        self.assertEqual(self.client.post(url,{'action':'suspend'}).status_code,302)
        self.asset.active=False;self.asset.save(update_fields=['active'])
        self.assertEqual(self.client.post(url,{'action':'resume'}).status_code,403)
        Membership.objects.filter(organisation=self.org,user=self.user).update(role='analyst')
        self.assertEqual(self.client.post(url,{'action':'suspend'}).status_code,403)

    def test_name_edit_cannot_change_lifecycle(self):
        self.assertEqual(self.heartbeat(self.token).status_code,200)
        self.agent.refresh_from_db();last_seen=self.agent.last_seen;digest=self.agent.token_hash
        self.assertEqual(self.client.post(reverse('edit',args=['agents',self.agent.pk]),{'name':'Renamed','active':'','asset':self.foreign.pk}).status_code,302)
        self.agent.refresh_from_db();self.assertEqual(self.agent.name,'Renamed');self.assertTrue(self.agent.active)
        self.assertEqual(self.agent.asset_id,self.asset.pk);self.assertEqual(self.agent.token_hash,digest);self.assertEqual(self.agent.last_seen,last_seen)

    def test_fleet_filters_and_no_foreign_data(self):
        url=reverse('listing',args=['agents'])
        self.assertContains(self.client.get(url,{'state':'never_seen'}),'Fleet reader')
        self.assertNotContains(self.client.get(url,{'state':'never_seen'}),'Foreign reader')
        self.assertEqual(self.heartbeat(self.token).status_code,200)
        self.assertNotContains(self.client.get(url,{'state':'never_seen'}),'Fleet reader')
        self.assertContains(self.client.get(url,{'state':'recent'}),'Fleet reader')
        self.assertEqual(self.client.get(url,{'state':'invalid'}).status_code,403)

    def test_lifecycle_rejects_missing_csrf_and_invalid_action(self):
        from django.test import Client
        from dam.models import AuditEntry
        guarded=Client(enforce_csrf_checks=True)
        guarded.force_login(self.user)
        url=reverse('collector_lifecycle',args=[self.agent.public_id])
        self.assertEqual(guarded.post(url,{'action':'suspend'}).status_code,403)
        self.assertEqual(self.client.post(url,{'action':'invalid'}).status_code,403)
        self.agent.refresh_from_db()
        self.assertTrue(self.agent.active)
        self.assertEqual(self.heartbeat(self.token).status_code,200)
        self.assertFalse(AuditEntry.objects.filter(organisation=self.org,action='collector_suspended').exists())


@override_settings(SECURE_SSL_REDIRECT=False)
class CollectorWriteFenceTests(TransactionTestCase):
    def setUp(self):
        self.org=Organisation.objects.create(name='Write fence lab')
        self.asset=Asset.objects.create(organisation=self.org,name='Write source',engine='postgresql')
        self.material,digest=issue_token()
        self.agent=Agent.objects.create(asset=self.asset,name='Write collector',token_hash=digest)

    def event(self):
        return {'source_id':str(uuid.uuid4()),'occurred_at':timezone.now().isoformat(),'operation':'SELECT'}

    def test_stale_credential_cannot_write_any_http_endpoint(self):
        from unittest.mock import patch
        from .models import MetadataSnapshot, Classification
        payloads={'events':[self.event()],
                  'inventory':{'database':'lab','columns':[],'settings':{}},
                  'snapshot':{'database':'lab','kind':'schema','captured_at':timezone.now().isoformat(),'complete':True,'records':[['a','b','int','NO']]},
                  'heartbeat':{}}
        Agent.objects.filter(pk=self.agent.pk).update(token_hash=issue_token()[1])
        with patch('dam.views.authenticate_agent',return_value=self.agent):
            for kind,payload in payloads.items():
                with self.subTest(kind=kind):
                    response=self.client.post(reverse('collector',args=[kind]),json.dumps(payload),content_type='application/json')
                    self.assertEqual(response.status_code,401)
        self.assertFalse(Event.objects.exists())
        self.assertFalse(MetadataSnapshot.objects.exists())
        self.assertFalse(Classification.objects.exists())
        self.agent.refresh_from_db()
        self.assertIsNone(self.agent.last_seen)

    def test_direct_ingest_rejects_disabled_asset_and_suspended_agent(self):
        from .services import CollectorUnauthorized, ingest
        Asset.objects.filter(pk=self.asset.pk).update(active=False)
        with self.assertRaises(CollectorUnauthorized):
            ingest(self.agent,[self.event()])
        Asset.objects.filter(pk=self.asset.pk).update(active=True)
        Agent.objects.filter(pk=self.agent.pk).update(active=False)
        with self.assertRaises(CollectorUnauthorized):
            ingest(self.agent,[self.event()])
        self.assertFalse(Event.objects.exists())

    def test_postgresql_rotation_wins_before_waiting_ingest(self):
        from concurrent.futures import ThreadPoolExecutor, TimeoutError
        from threading import Event as Signal
        from django.db import connection, connections, transaction
        from .services import CollectorUnauthorized, ingest, lock_collector_rows
        if connection.vendor!='postgresql':
            self.skipTest('PostgreSQL row-lock qualification')
        started=Signal()
        event=self.event()
        def worker():
            try:
                started.set()
                return ingest(self.agent,[event])
            finally:
                connections.close_all()
        with ThreadPoolExecutor(max_workers=1) as pool:
            with transaction.atomic():
                current=lock_collector_rows(self.agent)
                pending=pool.submit(worker)
                self.assertTrue(started.wait(5))
                with self.assertRaises(TimeoutError):
                    pending.result(timeout=0.2)
                current.token_hash=issue_token()[1]
                current.save(update_fields=['token_hash'])
            with self.assertRaises(CollectorUnauthorized):
                pending.result(timeout=10)
        self.assertFalse(Event.objects.exists())
        self.agent.refresh_from_db()
        self.assertEqual(ingest(self.agent,[event]),{'accepted':1,'duplicates':0})
