import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from cryptography.exceptions import InvalidSignature
from operations import recovery as r


def node(cluster='123', recovery=False, address='127.0.0.1', db='datamanone'):
    return dict(cluster=cluster, database=db, recovery=recovery, read_only=recovery,
                version=160004, address=address, port=5432)


class FakeClient:
    def __init__(self, row):
        self.row=row; self.calls=[]; self.changed=False
    def probe(self, service, database=None, endpoint=None):
        row=dict(self.row)
        if database: row['database']=database
        if self.changed and self.calls: row['read_only']=True
        return row
    def dsn(self, service, database=None, endpoint=None):
        return 'service='+service + (' dbname='+database if database else '')
    def run(self, program, args, **kwargs):
        self.calls.append((program,args))
        if program=='pg_dump':
            Path(next(x[7:] for x in args if x.startswith('--file='))).write_bytes(b'synthetic pg dump')
    def query(self, dsn, sql):
        if sql == r.RESTORE_RELATIONS:
            return json.dumps({**dict.fromkeys(r.RELATION_COUNTS, 1), **dict.fromkeys(r.RELATION_FAILURES, 0)}).encode()
        return b'{"migrations":9,"events":42}'


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.key=self.root/'sign.key'; self.pub=self.root/'public.pem'
        key=Ed25519PrivateKey.generate()
        self.key.write_bytes(key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())); self.key.chmod(0o600)
        self.pub.write_bytes(key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
    def bundle(self):
        return r.backup(FakeClient(node()),'source',self.root,self.key,'123')
    def test_backup_signed(self):
        self.assertEqual(r.verify_bundle(self.bundle(),self.pub)['source']['cluster'],'123')
    def test_tampered_dump(self):
        b=self.bundle(); (b/'database.dump').write_bytes(b'changed')
        with self.assertRaises(ValueError): r.verify_bundle(b,self.pub)
    def test_tampered_manifest(self):
        b=self.bundle(); (b/'manifest.json').write_bytes(b'{}')
        with self.assertRaises(InvalidSignature): r.verify_bundle(b,self.pub)
    def test_backup_cluster_mismatch(self):
        c=FakeClient(node())
        with self.assertRaises(ValueError): r.backup(c,'source',self.root,self.key,'456')
        self.assertEqual(c.calls,[])
    def test_backup_role_change(self):
        c=FakeClient(node()); c.changed=True
        with self.assertRaises(ValueError): r.backup(c,'source',self.root,self.key,'123')
        self.assertFalse(list(self.root.glob('dmo-backup-*')))
    def test_restore_same_cluster(self):
        c=FakeClient(node())
        with self.assertRaises(ValueError): r.restore_drill(c,'lab',self.bundle(),self.pub,'dmo_restore_test','123',self.root)
        self.assertEqual(c.calls,[])
    def test_restore_wrong_cluster(self):
        c=FakeClient(node('456'))
        with self.assertRaises(ValueError): r.restore_drill(c,'lab',self.bundle(),self.pub,'dmo_restore_test','789',self.root)
        self.assertEqual(c.calls,[])
    def test_restore_invalid_name(self):
        with self.assertRaises(ValueError): r.restore_drill(FakeClient(node('456')),'lab',self.bundle(),self.pub,'production','456',self.root)
    def test_restore_drill(self):
        c=FakeClient(node('456')); evidence=r.restore_drill(c,'lab',self.bundle(),self.pub,'dmo_restore_test','456',self.root)
        self.assertEqual(evidence['counts']['events'],42); self.assertFalse(evidence['production_approved'])
        self.assertTrue(evidence['restored_relationship_integrity'])
        self.assertIn('--single-transaction',c.calls[-1][1]); self.assertNotIn('--clean',c.calls[-1][1])
    def test_restore_rejects_unexpected_bundle_file(self):
        bundle=self.bundle()
        (bundle/'extra.txt').write_text('unexpected')
        client=FakeClient(node('456'))
        with self.assertRaises(ValueError):
            r.restore_drill(client,'lab',bundle,self.pub,'dmo_restore_test','456',self.root)
        self.assertEqual(client.calls,[])

    def test_restore_detects_changed_endpoint(self):
        client=FakeClient(node('456'))
        original=client.probe
        def changed(service,database=None,endpoint=None):
            row=original(service,database,endpoint)
            if database: row['port']=5433
            return row
        client.probe=changed
        with self.assertRaises(ValueError):
            r.restore_drill(client,'lab',self.bundle(),self.pub,'dmo_restore_test','456',self.root)
        self.assertEqual([p for p,_ in client.calls],['pg_restore','createdb'])

    def test_restore_rejects_cross_asset_event(self):
        client=FakeClient(node('456'))
        original=client.query
        def bad(dsn,sql):
            if sql == r.RESTORE_RELATIONS:
                row=json.loads(original(dsn,sql))
                row['event_collector_mismatches']=1
                return json.dumps(row).encode()
            return original(dsn,sql)
        client.query=bad
        with self.assertRaises(ValueError):
            r.restore_drill(client,'lab',self.bundle(),self.pub,'dmo_restore_test','456',self.root)

    def test_relation_counts_strict(self):
        row={**dict.fromkeys(r.RELATION_COUNTS, 1), **dict.fromkeys(r.RELATION_FAILURES, 0)}
        self.assertEqual(r.validate_restored_relations(row),row)
        for key in row:
            for bad in (False,-1,'0'):
                with self.subTest(key=key,bad=bad), self.assertRaises(ValueError):
                    r.validate_restored_relations({**row,key:bad})
        for key in r.RELATION_FAILURES:
            with self.assertRaises(ValueError):
                r.validate_restored_relations({**row,key:1})

    def test_create_failure_stops_restore(self):
        c=FakeClient(node('456')); run=c.run
        def fail(program,args,**kw):
            if program=='createdb': raise RuntimeError('exists')
            return run(program,args,**kw)
        c.run=fail
        with self.assertRaises(RuntimeError): r.restore_drill(c,'lab',self.bundle(),self.pub,'dmo_restore_test','456',self.root)
        self.assertEqual([x[0] for x in c.calls],['pg_restore'])
    def test_topology_primary(self):
        self.assertEqual(r.topology({'a':node(),'b':node(recovery=True,address='127.0.0.2')},'123')['status'],'observed_single_writable_primary')
    def test_topology_split_brain(self):
        self.assertEqual(r.topology({'a':node(),'b':node(address='127.0.0.2')},'123')['status'],'possible_split_brain')
    def test_topology_unreachable(self):
        self.assertEqual(r.topology({'a':node(),'b':None},'123')['status'],'incomplete_visibility')
    def test_topology_foreign(self):
        self.assertEqual(r.topology({'a':node('456')},'123')['status'],'foreign_cluster')
    def test_topology_duplicate(self):
        self.assertEqual(r.topology({'a':node(),'b':node()},'123')['status'],'duplicate_endpoint')
    def test_topology_no_primary(self):
        self.assertEqual(r.topology({'a':node(recovery=True)},'123')['status'],'no_writable_primary')
    def test_config_tls_and_environment(self):
        service=self.root/'service.conf'; passwd=self.root/'passfile'; passwd.write_text(''); passwd.chmod(0o600)
        service.write_text(f'[source]\nhost=localhost\ndbname=datamanone\nuser=backup\nsslmode=verify-full\nsslrootcert={self.pub}\n'); service.chmod(0o600)
        with patch.dict(os.environ,{'PGPASSWORD':'secret','PGOPTIONS':'unsafe','AWS_SECRET_ACCESS_KEY':'secret'}):
            c=r.Libpq(service,passwd); self.assertNotIn('PGPASSWORD',c.env); self.assertNotIn('PGOPTIONS',c.env); self.assertNotIn('AWS_SECRET_ACCESS_KEY',c.env)
        self.assertEqual(c.dsn('source',endpoint=node()),'service=source hostaddr=127.0.0.1 port=5432')
        service.write_text(service.read_text().replace('verify-full','require'))
        with self.assertRaises(ValueError): r.Libpq(service,passwd).dsn('source')
    @unittest.skipIf(os.name=='nt','POSIX permissions')
    def test_private_directory(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError): r.private_dir(self.root)
        self.root.chmod(0o700)
