import json,tempfile,unittest,time,copy,io
from pathlib import Path
from unittest.mock import MagicMock,patch
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509
from governance.local_ai import translate,validate,endpoint,decode
from agent.enrollment import authorize,enroll,verify
from agent.certificates import create_csr
import test_v05

class LocalAITests(unittest.TestCase):
    def response(self,filters,done=True):
        opener=MagicMock();opener.open.return_value.__enter__.return_value.read.return_value=json.dumps({'response':json.dumps(filters),'done':done}).encode();return opener
    def test_valid_translation(self):
        opener=self.response({'operation':'LOGIN','status':'failed','hours':48})
        self.assertEqual(translate('failed logins past two days','http://127.0.0.1:11434','local-model',opener),{'operation':'LOGIN','status':'failed','hours':48})
        req=opener.open.call_args.args[0];payload=json.loads(req.data);self.assertFalse(payload['stream']);self.assertEqual(req.full_url,'http://127.0.0.1:11434/api/generate');self.assertNotIn('Authorization',req.headers)
    def test_reject_external_endpoint(self):
        for url in ['https://127.0.0.1:11434','http://localhost:11434','http://evil.example:11434','http://127.0.0.1:11434/api','http://127.0.0.1:11434?x=1','http://x@127.0.0.1:11434','http://127.0.0.1']:
            with self.subTest(url=url),self.assertRaises(ValueError):endpoint(url)
    def test_reject_model_injection(self):
        for f in [{'asset__organisation':2},{'sql':'DROP TABLE events'},{'db_user__regex':'.*'},{'hours':True},{'hours':2161},{'status':[]},{'db_user':{'x':1}},{'operation':'SELECT * FROM x'},{}]:
            with self.subTest(f=f),self.assertRaises(ValueError):validate(f)
    def test_reject_duplicate_json_and_partial(self):
        with self.assertRaises(ValueError):decode('{"hours":24,"hours":48}')
        with self.assertRaises(ValueError):translate('test','http://127.0.0.1:11434','local-model',self.response({'hours':24},False))
    def test_oversized_response(self):
        o=self.response({'hours':24});o.open.return_value.__enter__.return_value.read.return_value=b'x'*32769
        with self.assertRaises(ValueError):translate('test','http://127.0.0.1:11434','local-model',o)

class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        fixture=test_v05.CertificatesTests();fixture.setUp();self.ca=fixture.ca;self.ca_key=fixture.key;self.sign=Ed25519PrivateKey.generate();self.now=int(time.time());_,self.csr=create_csr('lab-01');self.ticket=authorize(self.sign,'lab-01',self.csr,now=self.now)
    def test_replay_same_certificate(self):
        with tempfile.TemporaryDirectory() as d:
            args=(Path(d)/'ledger',self.sign.public_key(),self.ticket,'lab-01',self.csr,self.ca,self.ca_key)
            first=enroll(*args,now=self.now);second=enroll(*args,now=self.now+1);self.assertEqual(first,second);self.assertEqual(x509.load_pem_x509_certificate(first).subject,self.csr.subject)
    def test_wrong_csr_expired_and_identity(self):
        _,other=create_csr('lab-01')
        for agent,csr,now in [('lab-01',other,self.now),('other',self.csr,self.now),('lab-01',self.csr,self.now+900)]:
            with self.assertRaises(ValueError):verify(self.sign.public_key(),self.ticket,agent,csr,now)
    def test_tampered_ticket(self):
        ticket=copy.deepcopy(self.ticket);ticket['authorization']['days']=90
        with self.assertRaises(InvalidSignature):verify(self.sign.public_key(),ticket,'lab-01',self.csr,self.now)
    def test_untrusted_signer(self):
        with self.assertRaises(InvalidSignature):verify(Ed25519PrivateKey.generate().public_key(),self.ticket,'lab-01',self.csr,self.now)
    def test_private_ledger(self):
        import os
        if os.name!='posix':self.skipTest('POSIX mode check')
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d,0o755)
            with self.assertRaises(ValueError):enroll(Path(d)/'ledger',self.sign.public_key(),self.ticket,'lab-01',self.csr,self.ca,self.ca_key,now=self.now)

class TransportTests(unittest.TestCase):
    def test_no_proxy_and_response_limit(self):
        from agent.collector import Client
        with patch('agent.collector.build_opener') as opener:
            c=Client('http://127.0.0.1:8000','test',allow_http=True)
            self.assertEqual(opener.call_args.args[0].proxies,{})
            c.opener.open.return_value.__enter__.return_value.read.return_value=b'x'*65537
            with self.assertRaises(ValueError):c.send('heartbeat',{})
