import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from operations.collect_ci_evidence import collect, retrieve
from operations.ci_evidence import CONTRACT


class EvidenceCollectionTests(unittest.TestCase):
    commit='a'*40
    repo='example/project'
    ids={'tests':10,'release':11,'native':12}

    def test_bad_inputs_do_not_fetch(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'source'
            source.mkdir()
            fetch=Mock()
            for repo,commit,ids,dest in [
                ('../evil',self.commit,self.ids,Path(tmp)/'output'),
                (self.repo,'main',self.ids,Path(tmp)/'output'),
                (self.repo,self.commit,{'tests':True,'release':11,'native':12},Path(tmp)/'output'),
                (self.repo,self.commit,self.ids,source/'output')]:
                with self.assertRaises(ValueError):
                    collect(source,dest,repo,commit,ids,fetch=fetch)
            fetch.assert_not_called()

    @patch('operations.collect_ci_evidence.release.verify')
    @patch('operations.collect_ci_evidence.checkout_commit',return_value='a'*40)
    @patch('operations.collect_ci_evidence.ci_evidence.workflow_metadata')
    @patch('operations.collect_ci_evidence.ci_evidence.check_workflow')
    @patch('operations.collect_ci_evidence.ci_evidence.evaluate',return_value={'ci_evidence_consistent':True,'production_approved':False})
    def test_collect_only_expected_endpoints(self,evaluate,check,metadata,checkout,verify):
        metadata.side_effect=[({'id':i},{},{'report':{'id':i+100,'size_in_bytes':3}})
                              for i in self.ids.values()]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/'source'
            source.mkdir()
            dest=root/'evidence'
            calls=[]
            def fetch(endpoint,path,limit,**kw):
                calls.append(endpoint)
                path.write_bytes(b'abc')
            result=collect(source,dest,self.repo,self.commit,self.ids,fetch=fetch)
            self.assertTrue(result['ci_evidence_consistent'])
            self.assertFalse((dest/'INCOMPLETE').exists())
            self.assertTrue((dest/'assessment.json').is_file())
            self.assertEqual(len(calls),12)
            self.assertTrue(all('/runs/' in endpoint for endpoint in calls[:9]))
            self.assertEqual(calls[-1],'repos/example/project/actions/artifacts/112/zip')
            self.assertEqual(check.call_count,3)
            with self.assertRaises(FileExistsError):
                collect(source,dest,self.repo,self.commit,self.ids,fetch=fetch)

    @patch('operations.collect_ci_evidence.release.verify')
    @patch('operations.collect_ci_evidence.checkout_commit',return_value='a'*40)
    @patch('operations.collect_ci_evidence.ci_evidence.workflow_metadata',side_effect=ValueError('wrong commit'))
    def test_invalid_metadata_leaves_incomplete_without_archives(self,metadata,checkout,verify):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/'source'
            source.mkdir()
            dest=root/'evidence'
            fetch=Mock()
            with self.assertRaises(ValueError):
                collect(source,dest,self.repo,self.commit,self.ids,fetch=fetch)
            self.assertTrue((dest/'INCOMPLETE').exists())
            self.assertFalse((dest/'assessment.json').exists())
            self.assertEqual(fetch.call_count,3)

    def test_fixed_host_read_only_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'metadata'
            def run(args,stream,limit,**kw):
                self.assertEqual(args[:6],['/usr/bin/gh','api','--hostname','github.com','--method','GET'])
                self.assertEqual(limit,10)
                self.assertEqual(kw['timeout'],90)
                stream.write(b'{}')
            with patch('operations.collect_ci_evidence.executable',return_value='/usr/bin/gh'), patch('operations.collect_ci_evidence.bounded_output',side_effect=run):
                retrieve('repos/example/project/actions/runs/1',path,10,cwd=Path(tmp))
                self.assertEqual(path.read_bytes(),b'{}')
