import unittest,json,uuid,io,time
from agent.parsers import parse
from enterprise.protection import protection_sql
from enterprise.reports import xlsx,pdf
from enterprise.archive import seal,verify
from enterprise.sdk import evaluate
from enterprise.sso import verify_identity
from enterprise.query_gateway import authorize
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from cryptography.exceptions import InvalidSignature
import jwt
from openpyxl import load_workbook

class EnterpriseTests(unittest.TestCase):
    def test_export_formats(self):
        rows=[['=1+1','<redacted>']]; data=xlsx(['Name','Object'],rows)
        wb=load_workbook(io.BytesIO(data),read_only=True);self.assertEqual(wb.active['A2'].value,"'=1+1");self.assertNotEqual(wb.active['A2'].data_type,'f');wb.close()
        self.assertTrue(pdf(['Name','Object'],rows).startswith(b'%PDF-'))
    def test_empty_pdf(self):self.assertTrue(pdf(['A'],[]).startswith(b'%PDF-'))
    def test_archive_tamper_and_chain(self):
        key=ed25519.Ed25519PrivateKey.generate(); b=seal([{'id':1} ],key,'1','previous');self.assertEqual(verify(b,key.public_key(),'previous','1'),b['sha256'])
        with self.assertRaises(ValueError):verify(b,key.public_key(),'wrong')
        b['body']['records'][0]['id']=2
        with self.assertRaises(ValueError):verify(b,key.public_key())
    def test_archive_wrong_key(self):
        k=ed25519.Ed25519PrivateKey.generate();b=seal([],k,'1');other=ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(InvalidSignature):verify(b,other.public_key())
    def test_protection(self):
        s=protection_sql('public','people','protected','people_view','reader',{'id':'pass','email':'redact','secret':'null'});self.assertIn('REVOKE ALL ON TABLE "public"."people" FROM "reader"',s);self.assertIn("'[REDACTED]'",s);self.assertIn('security_barrier=true',s)
        with self.assertRaises(ValueError):protection_sql('public','x; DROP TABLE y','protected','v','reader',{'id':'pass'})
    def test_protection_identifier_boundaries(self):
        args=['public','people','protected','people_view','reader',{'id':'pass'}]
        for position in range(5):
            for bad in ('bad"name','x;SELECT 1','a'*64,None):
                invalid=args.copy();invalid[position]=bad
                with self.subTest(position=position,bad=bad), self.assertRaises(ValueError):
                    protection_sql(*invalid)
        for columns in ({'bad"name':'pass'},{'id':'raw SQL'}):
            with self.assertRaises(ValueError):protection_sql(*args[:5],columns)
        self.assertIn('OFFSET 0;',protection_sql(*args))
    def test_gateway_isolation_and_parameter_contract(self):
        c={'x':{'organisation_id':1,'roles':['analyst'],'parameters':['id'],'dsn_env':'DMO_GATEWAY_DSN_X','sql':'SELECT id FROM v WHERE id=%(id)s','columns':['id']}}
        self.assertIs(authorize(c,'x',1,'analyst',{'id':1}),c['x'])
        for org,role in [(2,'analyst'),(1,'viewer')]:
            with self.assertRaises(PermissionError):authorize(c,'x',org,role,{'id':1})
        with self.assertRaises(ValueError):authorize(c,'x',1,'analyst',{'id':1,'sql':'ignored'})
    def test_plugin(self):
        self.assertEqual(evaluate(lambda d:[{'key':'x','title':'Test','severity':'high'}],{'operation':'LOGIN'})[0]['severity'],'high')
        with self.assertRaises(ValueError):evaluate(lambda d:[{'key':'x','title':'Test','severity':'fatal'}],{})
    def test_sso_signature_audience_and_mfa(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048);now=int(time.time());c={'iss':'https://idp.test','aud':'dmo','sub':'s','iat':now,'exp':now+60,'acr':'2'}
        token=jwt.encode(c,key,algorithm='RS256');self.assertEqual(verify_identity(token,key.public_key(),c['iss'],'dmo',{'s':'user'},'2'),'user')
        with self.assertRaises(ValueError):verify_identity(token,key.public_key(),c['iss'],'dmo',{'s':'user'},'3')
        with self.assertRaises(jwt.InvalidAudienceError):verify_identity(token,key.public_key(),c['iss'],'other',{'s':'user'},'2')
    def test_native_exports(self):
        t='2026-01-01T00:00:00+00:00'; cases=[
          ('oracle-json',{'EVENT_TIMESTAMP_UTC':t,'ACTION_NAME':'SELECT','DBUSERNAME':'u','RETURN_CODE':0,'SQL_TEXT':'SECRET'},'SELECT','success'),
          ('sqlserver-json',{'event_time':t,'action_name':'SELECT','succeeded':True,'statement':'SECRET'},'SELECT','success'),
          ('mongo-json',{'ts':{'$date':t},'atype':'authCheck','param':{'command':'find','ns':'db.t','args':{'secret':'SECRET'}},'result':0},'SELECT','unknown'),
          ('mariadb-json',{'timestamp':t,'operation':'READ','object':'t','retcode':0,'query':'SECRET'},'SELECT','success'),
          ('clickhouse-json',{'event_time':t,'type':'QueryFinish','query_kind':'Select','result_rows':7,'query':'SECRET'},'SELECT','success')]
        for fmt,r,op,status in cases:
            with self.subTest(fmt=fmt):
                out=parse(json.dumps(r),fmt,str(uuid.uuid4()));self.assertEqual(out['operation'],op);self.assertEqual(out['status'],status);self.assertNotIn('SECRET',json.dumps(out))
