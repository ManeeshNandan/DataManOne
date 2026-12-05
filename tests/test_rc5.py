import base64
import hashlib
import json
import os
from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agent.certificates import create_csr, issue, write_new
from agent.lifecycle import locked, activate, recover, switch_pointer, pointer_value, atomic_json, local_command
from agent.managed_update import apply
from agent.renewal import prepare, status, install_approved, fingerprint
from agent.healthcheck import check
import test_v05

@unittest.skipUnless(os.name=='posix','POSIX lifecycle')
class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        for name in ('1.0.0','1.1.0'):(self.root/'releases'/name).mkdir(parents=True,mode=0o700)
        (self.root/'releases').chmod(0o700);switch_pointer(self.root,'releases','1.0.0')
    def test_success(self):
        with locked(self.root) as root:activate(root,'releases','1.1.0',lambda:None,lambda:None)
        self.assertEqual(pointer_value(self.root,'releases'),'1.1.0');self.assertFalse((self.root/'activation.json').exists())
    def test_health_failure_rolls_back(self):
        def health():
            if pointer_value(self.root,'releases')=='1.1.0':raise RuntimeError('bad')
        with locked(self.root) as root,self.assertRaises(RuntimeError):activate(root,'releases','1.1.0',lambda:None,health)
        self.assertEqual(pointer_value(self.root,'releases'),'1.0.0');self.assertFalse((self.root/'activation.json').exists())
    def test_recovery_after_interruption(self):
        atomic_json(self.root/'activation.json',{'previous':'1.0.0','candidate':'1.1.0','parent':'releases'});switch_pointer(self.root,'releases','1.1.0')
        with locked(self.root) as root:self.assertTrue(recover(root,'releases',lambda:None,lambda:None))
        self.assertEqual(pointer_value(self.root,'releases'),'1.0.0')
    def test_failed_recovery_retains_journal(self):
        def bad():raise RuntimeError('offline')
        with locked(self.root) as root,self.assertRaises(RuntimeError):activate(root,'releases','1.1.0',bad,lambda:None)
        self.assertTrue((self.root/'activation.json').exists());self.assertEqual(pointer_value(self.root,'releases'),'1.0.0')
    def test_concurrent_lock_rejected(self):
        with locked(self.root):
            with self.assertRaises(BlockingIOError),locked(self.root):pass
    def test_private_directory_required(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError),locked(self.root):pass
    def test_command_failure_and_no_shell(self):
        local_command([sys.executable,'-c','pass'])
        with self.assertRaises(RuntimeError):local_command([sys.executable,'-c','raise SystemExit(2)'])
        with self.assertRaises(ValueError):local_command(['python','-V'])

@unittest.skipUnless(os.name=='posix','POSIX lifecycle')
class RenewalTests(unittest.TestCase):
    def setUp(self):
        fixture=test_v05.CertificatesTests();fixture.setUp();self.ca=fixture.ca;self.ca_key=fixture.key;self.now=fixture.now
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        (self.root/'identities').mkdir(mode=0o700);key,csr=create_csr('lab-01');cert=issue(self.ca,self.ca_key,csr,'lab-01',5,now=self.now);self.old=fingerprint(cert);target=self.root/'identities'/self.old;target.mkdir(mode=0o700)
        write_new(target/'client.key',key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));write_new(target/'client.pem',cert.public_bytes(serialization.Encoding.PEM));switch_pointer(self.root,'identities',self.old)
    def signed(self,wrong=False):
        pending=prepare(self.root,'lab-01',self.ca,self.now);csr=x509.load_pem_x509_csr(pending.read_bytes())
        if wrong:_,csr=create_csr('lab-01')
        cert=issue(self.ca,self.ca_key,csr,'lab-01',30,now=self.now);out=self.root/'approved.pem';out.write_bytes(cert.public_bytes(serialization.Encoding.PEM));return out, fingerprint(cert)
    def test_due_and_idempotent(self):
        self.assertTrue(status(self.root,'lab-01',self.ca,self.now)['renewal_due']);self.assertIsNone(prepare(self.root,'lab-01',self.ca,self.now,renew_days=2));a=prepare(self.root,'lab-01',self.ca,self.now);raw=a.read_bytes();self.assertEqual(prepare(self.root,'lab-01',self.ca,self.now).read_bytes(),raw)
    def test_activate_rotates_key_and_retains_old(self):
        out,name=self.signed();self.assertEqual(install_approved(self.root,'lab-01',self.ca,out,lambda:None,lambda:None,self.now),name);self.assertEqual(pointer_value(self.root,'identities'),name);self.assertTrue((self.root/'identities'/self.old/'client.key').exists());self.assertFalse((self.root/'pending').exists())
    def test_wrong_key_rejected(self):
        out,_=self.signed(wrong=True)
        with self.assertRaises(ValueError):install_approved(self.root,'lab-01',self.ca,out,lambda:None,lambda:None,self.now)
        self.assertEqual(pointer_value(self.root,'identities'),self.old)
    def test_failed_health_preserves_csr(self):
        out,name=self.signed()
        def health():
            if pointer_value(self.root,'identities')==name:raise RuntimeError('no heartbeat')
        with self.assertRaises(RuntimeError):install_approved(self.root,'lab-01',self.ca,out,lambda:None,health,self.now)
        self.assertEqual(pointer_value(self.root,'identities'),self.old);self.assertTrue((self.root/'pending'/'request.csr').exists())

@unittest.skipUnless(os.name=='posix','POSIX lifecycle')
class ManagedUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.root=self.p/'root';self.root.mkdir(mode=0o700);(self.root/'releases').mkdir(mode=0o700);(self.root/'releases'/'1.0.0').mkdir(mode=0o700);switch_pointer(self.root,'releases','1.0.0');self.key=Ed25519PrivateKey.generate();(self.p/'key').write_bytes(self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    def release(self,version,duplicate=False):
        package=self.p/'package.zip'
        with zipfile.ZipFile(package,'w') as z:z.writestr('agent/collector.py','# test package')
        meta={'version':version,'filename':f'datamanone-agent-{version}.zip','sha256':hashlib.sha256(package.read_bytes()).hexdigest(),'size':package.stat().st_size};raw=json.dumps(meta).encode()
        if duplicate:raw=raw[:-1]+b',"size":1}'
        (self.p/'manifest').write_bytes(raw);(self.p/'signature').write_bytes(base64.b64encode(self.key.sign(raw)));return [self.root,package,self.p/'manifest',self.p/'signature',self.p/'key']
    def test_signed_update_success(self):
        self.assertEqual(apply(*self.release('1.1.0'),lambda:None,lambda:None),'1.1.0');self.assertEqual(pointer_value(self.root,'releases'),'1.1.0')
    def test_failed_update_rollback_prevents_replay(self):
        args=self.release('1.1.0')
        def health():
            if pointer_value(self.root,'releases')=='1.1.0':raise RuntimeError('bad')
        with self.assertRaises(RuntimeError):apply(*args,lambda:None,health)
        self.assertEqual(pointer_value(self.root,'releases'),'1.0.0')
        with self.assertRaises(ValueError):apply(*args,lambda:None,health)
    def test_duplicate_signed_manifest_denied(self):
        with self.assertRaises(ValueError):apply(*self.release('1.1.0',True),lambda:None,lambda:None)
    def test_bad_signature_denied(self):
        args=self.release('1.1.0');(self.p/'signature').write_bytes(base64.b64encode(bytes(64)))
        with self.assertRaises(Exception):apply(*args,lambda:None,lambda:None)
        self.assertEqual(pointer_value(self.root,'releases'),'1.0.0')

class HealthTests(unittest.TestCase):
    def test_heartbeat_contract(self):
        with patch('agent.healthcheck.Client') as client:
            client.return_value.send.return_value={'ok':True};check('https://example.invalid','test');client.return_value.send.assert_called_with('heartbeat',{})
            for value in ({'ok':1},{'ok':False},{'ok':True,'other':1}):
                client.return_value.send.return_value=value
                with self.assertRaises(RuntimeError):check('https://example.invalid','test')

class TickTests(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix','POSIX lifecycle')
    def test_disabled_modules_and_bad_config(self):
        from agent.lifecycle_tick import tick
        with tempfile.TemporaryDirectory() as d:
            config={'lock_root':d,'service':{'restart':['/bin/false'],'health':['/bin/false'],'timeout':5},'renewal':None,'update':None}
            self.assertEqual(tick(config),[])
            with self.assertRaises(ValueError):tick({**config,'unexpected':True})
