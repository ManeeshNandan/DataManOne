import io,struct,unittest,tempfile,zipfile,json,base64,hashlib
from pathlib import Path
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace as NS
from wire.postgres import result_packets,cstr
from wire.extended import Extended,split_frames
from agent.cloud_native import azure_collect,gcp_collect,AZ_COLUMNS
from agent.release_install import extract,install,switch
from engine.adaptive import score
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

class ExtendedTests(unittest.TestCase):
    def setUp(self):
        self.entry={'sql':'SELECT email FROM safe_view','roles':['reader'],'organisation_id':1,'columns':['email'],'dsn_env':'DMO_WIRE_DSN_LAB'}
        self.executed=[]
        def run(e,p):self.executed.append(e);return result_packets(['email'],[['[REDACTED]']])
        self.session=Extended({'queries':{'safe':self.entry}},{'role':'reader','organisation_id':1},run)
    def step(self,k,b):return self.session.step(k,b)[0]
    def parse(self):return self.step(b'P',b's\0'+cstr(self.entry['sql'])+b'\0\0')
    def bind(self):return self.step(b'B',b'p\0s\0'+b'\0'*6)
    def test_extended_success(self):
        self.assertEqual(self.parse()[:1],b'1');self.assertEqual(self.bind()[:1],b'2');self.assertEqual([k for k,_ in split_frames(self.step(b'D',b'Ss\0'))],[b't',b'T']);self.assertEqual(self.step(b'D',b'Pp\0')[:1],b'T');data=self.step(b'E',b'p\0'+bytes(4));self.assertEqual([k for k,_ in split_frames(data)],[b'D',b'C']);self.assertIn(b'[REDACTED]',data);self.assertEqual(len(self.executed),1);self.assertEqual(self.step(b'S',b'')[:1],b'Z')
    def test_denial_and_sync(self):
        self.assertEqual(self.step(b'P',b's\0SELECT * FROM raw\0\0\0')[:1],b'E');self.assertEqual(self.bind(),b'');self.assertEqual(self.step(b'S',b'')[:1],b'Z');self.assertFalse(self.executed);self.assertEqual(self.parse()[:1],b'1')
    def test_parameters_and_partial_fetch_denied(self):
        self.parse();self.assertEqual(self.step(b'B',b'p\0s\0\0\0\0\1')[:1],b'E');self.step(b'S',b'');self.bind();self.assertEqual(self.step(b'E',b'p\0'+struct.pack('!I',1))[:1],b'E');self.assertFalse(self.executed)
    def test_repeat_and_malformed_frames(self):
        self.parse();self.bind();self.step(b'E',b'p\0'+bytes(4));self.assertEqual(self.step(b'E',b'p\0'+bytes(4))[:1],b'E');self.assertEqual(len(self.executed),1);self.step(b'S',b'');self.assertEqual(self.step(b'P',b'no terminator')[:1],b'E')

class CloudTests(unittest.TestCase):
    def setUp(self):
        self.start=datetime(2026,1,1,tzinfo=timezone.utc);self.end=self.start+timedelta(minutes=1);self.resource='/subscriptions/test/resourceGroups/lab/providers/Microsoft.Sql/servers/demo/databases/lab';self.events=[]
    def send(self,kind,rows):self.events.extend(rows);return {'accepted':len(rows),'duplicates':0}
    def azure(self,status='Success'):
        row=dict(zip(AZ_COLUMNS,['event1',1,self.start,'SL',True,'lab','reader','','127.0.0.1','demo',1]));result=NS(status=status,tables=[NS(columns=AZ_COLUMNS,rows=[[row[k] for k in AZ_COLUMNS]])]);return NS(query_workspace=lambda *a,**k:result)
    def test_azure_stable_ids_and_status(self):
        for _ in range(2):self.assertEqual(azure_collect(self.azure(),'w',self.resource,'lab',self.start,self.end,self)['accepted'],1)
        self.assertEqual(self.events[0]['source_id'],self.events[1]['source_id']);self.assertEqual(self.events[0]['status'],'unknown');self.assertEqual(self.events[0]['operation'],'SELECT')
    def test_azure_partial_and_resource_injection(self):
        with self.assertRaises(RuntimeError):azure_collect(self.azure('Partial'),'w',self.resource,'lab',self.start,self.end,self)
        with self.assertRaises(ValueError):azure_collect(self.azure(),'w','/x"|take 1','lab',self.start,self.end,self)
        self.assertFalse(self.events)
    def test_gcp_structured_privacy(self):
        entry=NS(insert_id='id1',timestamp=self.start,log_name='projects/demo-project/logs/audit',resource=NS(type='cloudsql_database',labels={'database_id':'demo-project:lab'}),payload={'timestamp':self.start.isoformat(),'user':'reader','dbname':'lab','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.demo,SELECT private FROM demo,SECRET'})
        sdk=NS(list_entries=lambda **kw:iter([entry]));self.assertEqual(gcp_collect(sdk,'demo-project','audit','demo-project:lab','lab','pg-json',self.start,self.end,self)['accepted'],1);self.assertNotIn('SECRET',json.dumps(self.events));self.assertNotIn('SELECT private',json.dumps(self.events));entry.payload='raw SQL'
        with self.assertRaises(ValueError):gcp_collect(sdk,'demo-project','audit','demo-project:lab','lab','pg-json',self.start,self.end,self)
    def test_limit_and_ack(self):
        sdk=self.azure();result=sdk.query_workspace();result.tables[0].rows*=2;sdk.query_workspace=lambda *a,**k:result
        with self.assertRaises(OverflowError):azure_collect(sdk,'w',self.resource,'lab',self.start,self.end,self,limit=1)
        bad=NS(send=lambda *a:{'accepted':0,'duplicates':0})
        with self.assertRaises(RuntimeError):azure_collect(self.azure(),'w',self.resource,'lab',self.start,self.end,bad)

class AdaptiveTests(unittest.TestCase):
    def test_causal_and_robust(self):
        self.assertFalse(score(50000,[100]*10)['evaluated']);self.assertTrue(score(50000,[100]*40+[1000000])['anomalous']);self.assertFalse(score(105,[100]*40)['anomalous']);self.assertGreater(score(1000,[100]*40+[200]*100)['baseline'],100)

class ReleaseTests(unittest.TestCase):
    def test_reject_traversal_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'out').mkdir();z=p/'bad.zip'
            with zipfile.ZipFile(z,'w') as f:f.writestr('../escape','bad')
            with self.assertRaises(ValueError):extract(z,p/'out')
            with zipfile.ZipFile(z,'w') as f:
                i=zipfile.ZipInfo('link');i.external_attr=0o120777<<16;f.writestr(i,'../outside')
            with self.assertRaises(ValueError):extract(z,p/'out')
    def test_signed_release_activation_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);root=p/'root';(root/'releases'/'0.5.0').mkdir(parents=True);switch(root,'0.5.0');package=p/'agent.zip'
            with zipfile.ZipFile(package,'w') as f:f.writestr('agent/collector.py','# demo')
            k=Ed25519PrivateKey.generate();(p/'key').write_bytes(k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));raw=json.dumps({'version':'0.6.0','sha256':hashlib.sha256(package.read_bytes()).hexdigest(),'size':package.stat().st_size,'filename':'datamanone-agent-0.6.0.zip'}).encode();(p/'manifest').write_bytes(raw);(p/'sig').write_bytes(base64.b64encode(k.sign(raw)))
            self.assertEqual(install(root,package,p/'manifest',p/'sig',p/'key','0.5.0').readlink(),Path('releases/0.6.0'));self.assertTrue((root/'current'/'agent'/'collector.py').exists());self.assertEqual(switch(root,'0.5.0').readlink(),Path('releases/0.5.0'))
