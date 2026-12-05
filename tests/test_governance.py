import base64,hashlib, tempfile, unittest, uuid, json
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import Mock, MagicMock
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from governance.logic import totp,verify_totp,schema_delta,check_snapshot,posture_checks,correlation
from governance.vault import read_bundle,write_bundle
from agent.discovery import probe
from agent.poll_audit import poll_window,make_event
from enterprise.masking import mask_rows
from enterprise.archive import seal
from enterprise.worm import store
from engine.behaviour import seasonal_volume,isolation_score

class GovernanceTests(unittest.TestCase):
    def test_totp_rfc_and_replay(self):
        key=base64.b32encode(b'12345678901234567890').decode();self.assertEqual(totp(key,1),'287082');self.assertEqual(verify_totp(key,'287082',now=59),1);self.assertIsNone(verify_totp(key,'287082',now=59,last=1));self.assertIsNone(verify_totp(key,'000000',now=59))
    def test_schema_delta(self):
        self.assertEqual(schema_delta([['a','b','int','YES'],['a','c','text','NO']],[['a','b','bigint','YES'],['d','e','text','YES']]),{'added':[['d','e']],'removed':[['a','c']],'changed':[['a','b']]})
    def test_snapshot_validation(self):
        payload={'database':'db','kind':'schema','captured_at':'2026-01-01T00:00:00Z','complete':True,'records':[['public.test','id','int','NO']]};self.assertEqual(check_snapshot(payload)['records'],payload['records']);
        for change in ({'records':[['a','b','c','d','raw']]},{'captured_at':42},{'captured_at':'2026-01-01'},{'complete':'true'},{'records':payload['records']*2}):
            with self.assertRaises(ValueError):check_snapshot({**payload,**change})
    def test_posture(self):
        self.assertEqual(len(posture_checks('accounts',[['admin',True,True,False,False],['disabled',False,True,False,False]])),1);self.assertEqual(len(posture_checks('grants',[['PUBLIC','public.test','SELECT']])),1)
    def test_correlation(self):self.assertEqual(correlation(['bulk','bulk','honeytoken','unknown']),(100,['bulk','honeytoken']))
    def test_masking(self):
        rows=mask_rows(['id','patient','token'],[[1,'Alice','secret']],{'patient':{'admin':'pass','default':'redact'},'token':'hmac'},'viewer',b'x'*32);self.assertEqual(rows[0][:2],[1,'[REDACTED]']);self.assertNotEqual(rows[0][2],'secret');self.assertEqual(len(rows[0][2]),64)
        with self.assertRaises(ValueError):mask_rows(['id'],[[1]],{'other':'redact'},'viewer')
    def test_vault_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'vault';old=Fernet.generate_key();new=Fernet.generate_key();write_bundle(path,old,{'DMO_AGENT_TOKEN':'not-plaintext'});self.assertNotIn(b'not-plaintext',path.read_bytes());values=read_bundle(path,old);write_bundle(path,new,values);self.assertEqual(read_bundle(path,new),values)
            from cryptography.fernet import InvalidToken
            with self.assertRaises(InvalidToken):read_bundle(path,old)
    def test_discovery_allowlist(self):
        connect=MagicMock();result=probe([{'name':'lab','address':'127.0.0.1','engine':'postgresql','port':5432}],connect);self.assertEqual(result[0]['state'],'reachable');connect.assert_called_once_with(('127.0.0.1',5432),timeout=2)
        with self.assertRaises(ValueError):probe([{'name':'lab','address':'127.0.0.0/24','engine':'postgresql','port':5432}],connect)
    def test_poller_stable_and_ack(self):
        row={'hostname':'lab','event_time':'2026-01-01T00:00:00Z','query_id':'Q','type':'QueryFinish','query_kind':'SELECT','result_rows':3,'query':'must-not-export'};start=datetime(2026,1,1,tzinfo=timezone.utc);end=start+timedelta(minutes=1)
        event=make_event('clickhouse-json',row,'lab');self.assertEqual(event,make_event('clickhouse-json',row,'lab'));self.assertNotIn('query',event)
        client=Mock();client.send.return_value={'accepted':1,'duplicates':0};self.assertEqual(poll_window(client,'clickhouse-json','lab',start,end,reader=lambda *a:[row]),1)
        client.send.return_value={'accepted':0,'duplicates':0}
        with self.assertRaises(RuntimeError):poll_window(client,'clickhouse-json','lab',start,end,reader=lambda *a:[row])
        with self.assertRaises(OverflowError):poll_window(client,'clickhouse-json','lab',start,end,limit=1,reader=lambda *a:[row,row])
    def test_seasonal(self):
        self.assertFalse(seasonal_volume(1000,[1]*5)['evaluated']);self.assertTrue(seasonal_volume(10000,[100]*25)['anomalous']);self.assertFalse(seasonal_volume(100,[100]*25)['anomalous'])
    def test_isolation_score(self):
        try:import sklearn
        except ImportError:self.skipTest('Optional sklearn not installed')
        history=[100+i%30 for i in range(100)];self.assertLess(isolation_score(100000,history),isolation_score(115,history))
    def test_worm_verified_version(self):
        key=Ed25519PrivateKey.generate();bundle=seal([{'test':1}],key,'1');client=Mock();client.get_object_lock_configuration.return_value={'ObjectLockConfiguration':{'ObjectLockEnabled':'Enabled'}};client.get_bucket_versioning.return_value={'Status':'Enabled'};client.put_object.return_value={'VersionId':'v1'}
        client.head_object.side_effect=lambda **kw:{'ChecksumSHA256':client.put_object.call_args.kwargs['ChecksumSHA256'],'ContentLength':len(client.put_object.call_args.kwargs['Body'])};client.get_object_retention.side_effect=lambda **kw:{'Retention':{'Mode':'COMPLIANCE','RetainUntilDate':client.put_object.call_args.kwargs['ObjectLockRetainUntilDate']}};client.get_object_legal_hold.return_value={'LegalHold':{'Status':'ON'}}
        self.assertEqual(store(client,'test',bundle,key.public_key(),10,1,True)['version'],'v1');client.head_object.side_effect=None;client.head_object.return_value={'ChecksumSHA256':'bad','ContentLength':0}
        with self.assertRaises(RuntimeError):store(client,'test',bundle,key.public_key(),10,1)
        client.get_bucket_versioning.return_value={'Status':'Suspended'}
        with self.assertRaises(ValueError):store(client,'test',bundle,key.public_key(),10,1)
    def test_redis_acl_metadata_only(self):
        from agent.redis_acl import adapt_acl
        row={'entry-id':1,'timestamp-created':1000,'timestamp-last-updated':2000,'count':2,'reason':'auth','username':'lab','object':'never-export','client-info':'private'}
        e=adapt_acl(row,'lab');self.assertEqual(e['operation'],'LOGIN');self.assertEqual(e['status'],'failed');self.assertNotIn('object',e);self.assertNotIn('client-info',e);self.assertEqual(e,adapt_acl(row,'lab'))
