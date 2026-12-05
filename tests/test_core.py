import json, tempfile, unittest, uuid
from datetime import datetime, timezone
from pathlib import Path
from engine.events import normalize
from engine.rules import matches, anomaly
from agent.parsers import parse
from agent.collector import Spool, Client
from addons.builtin import classify, posture

def pg_event():
    return {'timestamp':'2026-12-05 12:00:00 UTC','user':'audit_user','dbname':'lab','remote_host':'192.0.2.1','application_name':'test','session_id':'abc','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.patient,"SELECT * FROM patient WHERE secret = \'private-value\'",<not logged>,15000'}

def event(**updates):
    return {'source_id':str(uuid.uuid4()),'occurred_at':'2026-12-05T12:00:00+00:00','operation':'SELECT','object_name':'public.patient','rows':15000,**updates}

class CoreTests(unittest.TestCase):
    def test_metadata_only(self):
        e=parse(json.dumps(pg_event()),'pg-json',str(uuid.uuid4()))
        self.assertEqual(e['rows'],15000); self.assertEqual(e['status'],'unknown'); self.assertNotIn('private-value',json.dumps(e))
        self.assertEqual(e['object_name'],'public.patient')
    def test_input_validation(self):
        for data in [event(query='select secret'),event(rows=-1),event(rows=True),event(duration_ms=float('inf')),event(occurred_at='2026-01-01T00:00:00'),event(client_ip='unknown')]:
            with self.subTest(data=data), self.assertRaises(ValueError): normalize(data)
    def test_rules(self):
        e=normalize(event(db_user='Reporting',client_ip='192.0.2.1'))
        self.assertTrue(matches(e,{'operation':'SELECT','object_pattern':'PUBLIC.PAT*','min_rows':10000,'user_pattern':'report*','allowed_cidr':'10.0.0.0/8'}))
        self.assertFalse(matches(e,{'outside_hours':True})); self.assertFalse(matches(e,{'allowed_cidr':'192.0.2.0/24'}))
        e['rows']=None; self.assertFalse(matches(e,{'min_rows':1}))
    def test_anomaly(self):
        self.assertTrue(anomaly(15000,[100]*20)); self.assertFalse(anomaly(15000,[100]*19)); self.assertFalse(anomaly(None,[100]*50)); self.assertFalse(anomaly(150,[100]*20))
    def test_classification(self):
        self.assertEqual(classify('public.patient','diagnosis'),'health'); self.assertEqual(classify('users','api_key'),'credential'); self.assertIsNone(classify('orders','item_count'))
    def test_posture(self):
        self.assertEqual({f['check_key'] for f in posture({'ssl':'off','log_connections':'on','shared_preload_libraries':'other'})},{'ssl','pgaudit'})
        self.assertEqual(posture({}),[])
    def test_login(self):
        r=pg_event();r['message']='password authentication failed';r['state_code']='28P01';r['error_severity']='FATAL'
        e=parse(json.dumps(r),'pg-json',str(uuid.uuid4())); self.assertEqual((e['operation'],e['status']),('LOGIN','failed'))
    def test_mysql(self):
        r={'class':'connection','event':'connect','timestamp':'2026-12-05T10:00:00Z','account':{'user':'lab'},'connection_data':{'status':0},'login':{'ip':'192.0.2.1'}}
        self.assertEqual(parse(json.dumps(r),'mysql-json',str(uuid.uuid4()))['status'],'success')
    def test_spool_restart_and_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            log=Path(tmp)/'audit.log'; log.write_text(json.dumps(pg_event())+'\n'); path=Path(tmp)/'spool.db'
            s=Spool(path); self.assertEqual(s.capture(log,'pg-json'),(1,0)); self.assertEqual(s.capture(log,'pg-json'),(0,0)); s.db.close()
            s=Spool(path)
            class Failure:
                def send(self,*a): raise OSError('offline')
            with self.assertRaises(OSError): s.flush(Failure())
            self.assertEqual(s.db.execute('SELECT count(*) FROM queue').fetchone()[0],1)
            class Success:
                def send(self,k,body): return {'accepted':len(body),'duplicates':0}
            self.assertEqual(s.flush(Success()),1);self.assertEqual(s.flush(Success()),0);s.db.close()
    def test_partial_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            log=Path(tmp)/'a'; log.write_text(json.dumps(pg_event()));s=Spool(Path(tmp)/'db')
            self.assertEqual(s.capture(log,'pg-json'),(0,0)); log.write_text(log.read_text()+'\n');self.assertEqual(s.capture(log,'pg-json'),(1,0));s.db.close()
    def test_transport_restriction(self):
        with self.assertRaises(ValueError): Client('http://example.com','fake',True)
        with self.assertRaises(ValueError): Client('https://example.com','')
if __name__=='__main__': unittest.main()
