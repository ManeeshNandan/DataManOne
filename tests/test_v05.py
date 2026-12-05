import io,json,tempfile,unittest,uuid
from pathlib import Path
from datetime import datetime,timedelta,timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from openpyxl import load_workbook
from operations.report_files import generate
from agent.certificates import create_csr,issue,crl,write_new
from agent.cloudwatch import collect,checkpoint

class ReportsTests(unittest.TestCase):
    def test_large_xlsx_formula_safe(self):
        data,n=generate('xlsx',['row','field'],((i,'=1+1') for i in range(12001)))
        self.assertEqual(n,12001)
        wb=load_workbook(io.BytesIO(data),read_only=True)
        rows=wb.active.iter_rows(values_only=True);self.assertEqual(next(rows),('row','field'));self.assertEqual(next(rows),('0',"'=1+1"));self.assertEqual(sum(1 for _ in rows),12000);wb.close()
    def test_pdf_multi_page(self):
        data,n=generate('pdf',['row','text'],((i,'text') for i in range(650)))
        self.assertEqual(n,650);self.assertTrue(data.startswith(b'%PDF'));self.assertGreater(data.count(b'/Type /Page'),10)
    def test_budget_no_truncation(self):
        for fmt in ('pdf','xlsx'):
            with self.subTest(fmt=fmt),self.assertRaises(OverflowError):generate(fmt,['a'],[(1,),(2,)],max_rows=1)
    def test_bad_row_width(self):
        with self.assertRaises(ValueError):generate('xlsx',['a'],[(1,2)])

class CertificatesTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc);self.key=ec.generate_private_key(ec.SECP256R1());subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'DMO test CA')]);self.ca=x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(self.key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(self.now-timedelta(days=1)).not_valid_after(self.now+timedelta(days=40)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),True).sign(self.key,hashes.SHA256())
    def test_client_certificate_and_crl(self):
        key,csr=create_csr('lab-01');c=issue(self.ca,self.key,csr,'lab-01',30,now=self.now)
        self.assertFalse(c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca);self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH,c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        self.ca.public_key().verify(c.signature,c.tbs_certificate_bytes,ec.ECDSA(c.signature_hash_algorithm))
        rev=crl(self.ca,self.key,[c.serial_number],now=self.now);self.assertTrue(rev.is_signature_valid(self.key.public_key()));self.assertIsNotNone(rev.get_revoked_certificate_by_serial_number(c.serial_number));new=crl(self.ca,self.key,[1],previous=rev,now=self.now);self.assertEqual(len(new),2)
    def test_wrong_identity_and_key(self):
        _,csr=create_csr('lab-01')
        with self.assertRaises(ValueError):issue(self.ca,self.key,csr,'lab-02')
        with self.assertRaises(ValueError):issue(self.ca,ec.generate_private_key(ec.SECP256R1()),csr,'lab-01')
    def test_exclusive_write(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'secret';write_new(p,b'first')
            with self.assertRaises(FileExistsError):write_new(p,b'second')
            self.assertEqual(p.read_bytes(),b'first')

class CloudTests(unittest.TestCase):
    def sample(self):
        message=json.dumps({'timestamp':'2026-01-01T00:00:00+00:00','user':'dbuser','dbname':'demo','message':'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.example,SELECT secret FROM example,PRIVATE'})
        return {'eventId':'id1','logStreamName':'stream1','message':message}
    def sdk(self,pages):
        class SDK:
            def get_paginator(self,name):return self
            def paginate(self,**kwargs):return iter(pages)
        return SDK()
    def test_pages_privacy_and_stable_ids(self):
        class Client:
            events=[]
            def send(self,kind,rows):self.events.extend(rows);return {'accepted':len(rows),'duplicates':0}
        c=Client();row=self.sample();sdk=self.sdk([{'events':[]},{'events':[row]}]);self.assertEqual(collect(sdk,'group','source','pg-json',0,10,c)['accepted'],1)
        collect(sdk,'group','source','pg-json',0,10,c);self.assertEqual(c.events[0]['source_id'],c.events[1]['source_id']);self.assertNotIn('PRIVATE',json.dumps(c.events));self.assertNotIn('SELECT secret',json.dumps(c.events))
    def test_ack_and_parse_failure(self):
        class Client:
            def send(self,*a):return {'accepted':0,'duplicates':0}
        with self.assertRaises(RuntimeError):collect(self.sdk([{'events':[self.sample()]}]),'g','s','pg-json',0,10,Client())
        row=self.sample();row['message']='invalid'
        with self.assertRaises(ValueError):collect(self.sdk([{'events':[row]}]),'g','s','pg-json',0,10,Client())
    def test_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'cp';checkpoint(p,['a'],100);checkpoint(p,['a'],200);self.assertEqual(json.loads(p.read_text())['cursor'],200)

class SetupTests(unittest.TestCase):
    def test_config_safe_defaults(self):
        from operations.setup_config import configuration
        value=configuration('portal.example.org','db.example.org',5432,'datamanone','dmo','test"\\pw','/etc/ssl/ca.pem')
        self.assertIn('DMO_DB_SSLMODE="verify-full"',value);self.assertIn('DMO_LOCAL_MFA="1"',value);self.assertIn('DMO_DEBUG="0"',value);self.assertNotIn('DMO_TRUST_PROXY',value)
        with self.assertRaises(ValueError):configuration('bad.example.org\nX=1','db.example.org',5432,'datamanone','dmo','test','/etc/ssl/ca.pem')
        with self.assertRaises(ValueError):configuration('portal.example.org','db.example.org',5432,'datamanone','dmo','test\nX=1','/etc/ssl/ca.pem')
