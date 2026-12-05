import base64, hashlib, io, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from enterprise.archive import seal, canonical
from enterprise.retention import verify_remote, eligible_members
from operations.ha import database_options, writable
from operations.locks import maintenance_lock
from operations.preflight import check
from agent.windows_service import launch_spec

class HATests(unittest.TestCase):
    def test_primary_options(self):
        result=database_options({'DMO_DB_HOST':'primary.example.org,standby.example.org','DMO_DB_PORT':'5432,5433'})
        self.assertEqual(result['OPTIONS']['target_session_attrs'],'read-write');self.assertTrue(result['CONN_HEALTH_CHECKS'])
        self.assertEqual(result['HOST'],'primary.example.org,standby.example.org')
    def test_bad_hosts_and_ports(self):
        for env in [{'DMO_DB_HOST':'a,a'}, {'DMO_DB_HOST':'a,b','DMO_DB_PORT':'5432,5433,5434'},{'DMO_DB_HOST':'a;bad'},{'DMO_DB_HOST':'a','DMO_DB_CONNECT_TIMEOUT':'100'}]:
            with self.assertRaises(ValueError):database_options(env)
    def test_tls_and_writability(self):
        with self.assertRaises(ValueError):database_options({'DMO_DB_HOST':'a','DMO_DB_SSLMODE':'require'})
        self.assertTrue(writable((False,'off')));self.assertFalse(writable((True,'off')));self.assertFalse(writable((False,'on')))
    def test_singleton_unlock_on_error(self):
        conn=MagicMock();conn.vendor='postgresql';cur=conn.cursor.return_value.__enter__.return_value;cur.fetchone.return_value=(True,)
        with self.assertRaises(RuntimeError):
            with maintenance_lock(conn) as acquired:
                self.assertTrue(acquired);raise RuntimeError('test')
        self.assertIn('pg_advisory_unlock',cur.execute.call_args.args[0])
    def test_singleton_skip(self):
        conn=MagicMock();conn.vendor='postgresql';cur=conn.cursor.return_value.__enter__.return_value;cur.fetchone.return_value=(False,)
        with maintenance_lock(conn) as acquired:self.assertFalse(acquired)
        self.assertEqual(cur.execute.call_count,1)

class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc);self.until=self.now+timedelta(days=30);self.key=Ed25519PrivateKey.generate();self.bundle=seal([{'asset_id':'a','source_id':'b'}],self.key,'1');self.raw=canonical(self.bundle);digest=self.bundle['sha256']
        self.receipt={'organisation':1,'key':f'audit/1/{digest}.json','version':'v1','digest':digest,'previous':'','retain_until':self.until,'event_count':1}
        self.client=MagicMock();self.client.get_object_retention.return_value={'Retention':{'Mode':'COMPLIANCE','RetainUntilDate':self.until}}
        self.client.head_object.return_value={'ContentLength':len(self.raw),'ChecksumSHA256':base64.b64encode(hashlib.sha256(self.raw).digest()).decode()}
        self.client.get_object.return_value={'Body':io.BytesIO(self.raw)}
    def verify(self):return verify_remote(self.client,'bucket',self.receipt,self.key.public_key(),self.now)
    def test_verified_members(self):
        self.assertEqual(eligible_members(self.verify(),[(17,'a','b')]),[17]);self.assertTrue(self.client.get_object.return_value['Body'].closed)
    def test_expired_and_wrong_mode(self):
        self.client.get_object_retention.return_value={'Retention':{'Mode':'GOVERNANCE','RetainUntilDate':self.until}}
        with self.assertRaises(ValueError):self.verify()
        self.client.get_object_retention.return_value={'Retention':{'Mode':'COMPLIANCE','RetainUntilDate':self.now}}
        with self.assertRaises(ValueError):self.verify()
    def test_missing_member(self):
        with self.assertRaises(ValueError):eligible_members(self.verify(),[(17,'a','other')])
    def test_tampered_object(self):
        self.client.get_object.return_value={'Body':io.BytesIO(b'X'+self.raw[1:])}
        with self.assertRaises(ValueError):self.verify()
    def test_cross_tenant(self):
        self.receipt['organisation']=2
        with self.assertRaises(ValueError):self.verify()
    def test_wrong_count(self):
        self.receipt['event_count']=2
        with self.assertRaises(ValueError):self.verify()

class InstallTests(unittest.TestCase):
    def test_preflight(self):
        self.assertTrue(check({}))
        with tempfile.TemporaryDirectory() as d:
            ca=Path(d)/'ca.pem';ca.write_text('test')
            self.assertEqual(check({'DMO_DB_HOST':'db.example.org','DMO_SECRET_KEY':'x'*64,'DMO_ALLOWED_HOSTS':'site.example.org','DMO_DB_PASSWORD':'secret','DMO_DB_SSLROOTCERT':str(ca)}),[])
    def test_service_credentials_not_arguments(self):
        root=str(Path.cwd());config={'server':'https://example.org','logs':str(Path(root)/'*.json'),'format':'pg-json','spool':str(Path(root)/'spool.db'),'ca':str(Path(root)/'ca.pem'),'env':{'DMO_AGENT_TOKEN':'private-token'}}
        argv,env,cwd=launch_spec(config,root);self.assertNotIn('private-token',' '.join(argv));self.assertEqual(env['DMO_AGENT_TOKEN'],'private-token');self.assertEqual(cwd,root)
        config['server']='http://example.org'
        with self.assertRaises(ValueError):launch_spec(config,root)
    def test_service_invalid_configuration(self):
        with self.assertRaises(ValueError):launch_spec({'arbitrary_command':'bad'},'.')

if __name__=='__main__':unittest.main()
