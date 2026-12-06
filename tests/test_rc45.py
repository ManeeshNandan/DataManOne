import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from operations.ci_evidence import CONTRACT, check_workflow, native_report, named_records


class CIEvidenceTests(unittest.TestCase):
    commit='a'*40
    repo='example/project'

    def fixture(self, root):
        name,path,jobs,artifacts=CONTRACT['native']
        run={'id':12,'name':name,'path':path,'head_sha':self.commit,'event':'push',
             'status':'completed','conclusion':'success','run_attempt':1,
             'repository':{'id':8,'full_name':self.repo},
             'head_repository':{'id':8,'full_name':self.repo}}
        jobs={'total_count':1,'jobs':[{'id':25,'name':jobs[0],'run_id':12,'run_attempt':1,
               'head_sha':self.commit,'status':'completed','conclusion':'success'}]}
        archive=root/'42.zip'
        with zipfile.ZipFile(archive,'w') as stream:
            stream.writestr('dmo-native-evidence.json','{"fixture":true}')
        data=archive.read_bytes()
        artifacts={'total_count':1,'artifacts':[{'id':42,'name':artifacts[0],'expired':False,
                   'digest':'sha256:'+hashlib.sha256(data).hexdigest(),'size_in_bytes':len(data),
                   'workflow_run':{'id':12,'repository_id':8,'head_repository_id':8,'head_sha':self.commit}}]}
        return {'run':run,'jobs':jobs,'artifacts':artifacts}

    def write(self, root, rows):
        for name,row in rows.items():
            (root/(name+'.json')).write_text(json.dumps(row),encoding='utf-8')

    def test_complete_metadata_and_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            self.write(root,self.fixture(root))
            summary,archives=check_workflow(root,'native',self.repo,self.commit)
            self.assertEqual(summary,{'run_id':12,'jobs':1,'artifacts':1})
            self.assertEqual(native_report(archives['native-production-lab-evidence']),{'fixture':True})
            (root/'42.zip').write_bytes(b'corrupt')
            with self.assertRaises(ValueError):check_workflow(root,'native',self.repo,self.commit)

    def test_reject_mixed_stale_or_incomplete_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            base=self.fixture(root)
            for case in ('wrong_run_sha','wrong_job_sha','failed_job','missing_job','rerun',
                         'wrong_artifact_run','expired','missing_digest','wrong_digest','fork'):
                rows=copy.deepcopy(base)
                run,job,artifact=rows['run'],rows['jobs']['jobs'][0],rows['artifacts']['artifacts'][0]
                if case=='wrong_run_sha':run['head_sha']='b'*40
                if case=='wrong_job_sha':job['head_sha']='b'*40
                if case=='failed_job':job['conclusion']='failure'
                if case=='missing_job':rows['jobs']['jobs']=[]
                if case=='rerun':run['run_attempt']=2
                if case=='wrong_artifact_run':artifact['workflow_run']['id']=13
                if case=='expired':artifact['expired']=True
                if case=='missing_digest':artifact.pop('digest')
                if case=='wrong_digest':artifact['digest']='sha256:'+'0'*64
                if case=='fork':run['head_repository']['id']=9
                self.write(root,rows)
                with self.subTest(case=case),self.assertRaises(ValueError):
                    check_workflow(root,'native',self.repo,self.commit)

    def test_duplicate_records_rejected(self):
        row={'id':1,'name':'a'}
        with self.assertRaises(ValueError):
            named_records({'total_count':2,'jobs':[row,row]},'jobs',('a','b'))

    def test_native_report_requires_exact_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive=Path(tmp)/'missing.zip'
            with zipfile.ZipFile(archive,'w') as stream:
                stream.writestr('other.json','{}')
            with self.assertRaises(ValueError):native_report(archive)
