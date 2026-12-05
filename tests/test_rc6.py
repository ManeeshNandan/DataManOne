import copy
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from enterprise.retention_coordination import (attest, approve, verify_evidence, validate_plan, plan_digest, coverage, load_json, save_json)
from enterprise.hold import hold_version, require_not_held

class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc)
        self.coordinator=Ed25519PrivateKey.generate();self.keys={s:Ed25519PrivateKey.generate() for s in ('clickhouse','kafka')}
        self.plan={'version':1,'deployment':'lab-1','organisation':7,'nonce':str(uuid.uuid4()),'created_at':self.now.isoformat(),'expires_at':(self.now+timedelta(hours=1)).isoformat(),'retention_days':30,'events':[{'pk':1,'asset':str(uuid.uuid4()),'source':str(uuid.uuid4()),'archive':'a'*64,'version':'version-1','occurred_at':(self.now-timedelta(days=40)).isoformat(),'deliveries':{'clickhouse':(self.now-timedelta(days=39)).isoformat(),'kafka':(self.now-timedelta(days=39)).isoformat()}}]}
        self.evidence={s:attest(self.plan,s,'case-'+s,k,self.now) for s,k in self.keys.items()}
        self.approval=approve(self.plan,'review-1',self.coordinator,self.evidence,self.now)
    def verify(self,plan=None,approval=None,evidence=None,keys=None,deployment='lab-1',now=None):
        return verify_evidence(self.plan if plan is None else plan,self.approval if approval is None else approval,self.evidence if evidence is None else evidence,self.coordinator.public_key(),{s:k.public_key() for s,k in self.keys.items()} if keys is None else keys,deployment,now or self.now)
    def test_valid_evidence(self):
        self.assertEqual(self.verify(),plan_digest(self.plan));self.assertNotEqual(coverage(self.plan,'clickhouse'), '0'*64)
    def test_missing_sink(self):
        with self.assertRaises(ValueError):self.verify(evidence={'kafka':self.evidence['kafka']})
    def test_extra_sink(self):
        with self.assertRaises(ValueError):self.verify(evidence={**self.evidence,'syslog':self.evidence['kafka']})
    def test_changed_plan(self):
        p=copy.deepcopy(self.plan);p['events'][0]['version']='other'
        with self.assertRaises(ValueError):self.verify(plan=p)
    def test_wrong_deployment(self):
        with self.assertRaises(ValueError):self.verify(deployment='other')
    def test_expired(self):
        with self.assertRaises(ValueError):self.verify(now=self.now+timedelta(hours=2))
    def test_reused_signer(self):
        with self.assertRaises(ValueError):self.verify(keys={s:self.coordinator.public_key() for s in self.keys})
    def test_wrong_key(self):
        with self.assertRaises(InvalidSignature):self.verify(keys={s:Ed25519PrivateKey.generate().public_key() for s in self.keys})
    def test_approval_binds_evidence(self):
        evidence=copy.deepcopy(self.evidence);evidence['kafka']=attest(self.plan,'kafka','other-case',self.keys['kafka'],self.now)
        with self.assertRaises(ValueError):self.verify(evidence=evidence)
    def test_approval_must_follow_sink_checks(self):
        evidence={s:attest(self.plan,s,'case-'+s,k,self.now+timedelta(seconds=1)) for s,k in self.keys.items()}
        approval=approve(self.plan,'case',self.coordinator,evidence,self.now)
        with self.assertRaises(ValueError):self.verify(approval=approval,evidence=evidence,now=self.now+timedelta(seconds=2))
    def test_future_delivery(self):
        p=copy.deepcopy(self.plan);p['events'][0]['deliveries']['kafka']=(self.now+timedelta(seconds=1)).isoformat()
        with self.assertRaises(ValueError):validate_plan(p,self.now)
    def test_pending_delivery(self):
        p=copy.deepcopy(self.plan);p['events'][0]['deliveries']['kafka']=None
        with self.assertRaises(ValueError):validate_plan(p,self.now)
    def test_duplicate_event(self):
        p=copy.deepcopy(self.plan);p['events'].append(copy.deepcopy(p['events'][0]))
        with self.assertRaises(ValueError):validate_plan(p,self.now)
    def test_unexpired_event(self):
        p=copy.deepcopy(self.plan);p['events'][0]['occurred_at']=self.now.isoformat()
        with self.assertRaises(ValueError):validate_plan(p,self.now)
    def test_safe_file_io(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'plan.json';save_json(p,self.plan);self.assertEqual(load_json(p),self.plan)
            with self.assertRaises(FileExistsError):save_json(p,self.plan)
            p.write_text('{"a":1,"a":2}')
            with self.assertRaises(ValueError):load_json(p)

class HoldTests(unittest.TestCase):
    def setUp(self):
        self.client=MagicMock();self.digest='a'*64;self.args=(self.client,'bucket',7,'audit/7/'+self.digest+'.json','v1',self.digest)
    def test_hold_applied_to_exact_version(self):
        self.client.get_object_legal_hold.side_effect=[{'LegalHold':{'Status':'OFF'}},{'LegalHold':{'Status':'ON'}}]
        self.assertTrue(hold_version(*self.args));self.client.put_object_legal_hold.assert_called_once_with(Bucket='bucket',Key=self.args[3],VersionId='v1',LegalHold={'Status':'ON'})
    def test_hold_idempotent(self):
        self.client.get_object_legal_hold.return_value={'LegalHold':{'Status':'ON'}};self.assertTrue(hold_version(*self.args));self.client.put_object_legal_hold.assert_not_called()
    def test_unconfirmed_hold(self):
        self.client.get_object_legal_hold.return_value={'LegalHold':{'Status':'OFF'}}
        with self.assertRaises(RuntimeError):hold_version(*self.args)
    def test_cross_scope(self):
        with self.assertRaises(ValueError):hold_version(self.client,'bucket',8,self.args[3],'v1',self.digest)
        self.client.get_object_legal_hold.assert_not_called()
    def test_active_hold_blocks_purge(self):
        self.client.get_object_legal_hold.return_value={'LegalHold':{'Status':'ON'}}
        with self.assertRaises(ValueError):require_not_held(self.client,'bucket',self.args[3],'v1')
    def test_off_allows_verification(self):
        self.client.get_object_legal_hold.return_value={'LegalHold':{'Status':'OFF'}};require_not_held(self.client,'bucket',self.args[3],'v1')

if __name__=='__main__':unittest.main()
