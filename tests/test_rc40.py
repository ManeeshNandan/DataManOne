import tempfile
import unittest
from pathlib import Path
from operations import release
from operations.deployment_contract import check
from operations.production_gate import LOCAL_GATES, local_gate_summary, evaluate
from unittest.mock import patch


class ReleaseContractTests(unittest.TestCase):
    def test_complete_gate_set_only(self):
        rows = [{'gate': name, 'status':'passed'} for name in LOCAL_GATES]
        self.assertTrue(local_gate_summary(rows)['passed'])
        self.assertFalse(local_gate_summary([])['passed'])
        self.assertEqual(local_gate_summary(rows[:-1])['missing'], ['final_source_integrity'])
        self.assertEqual(local_gate_summary(rows+[rows[0]])['duplicate'], ['source_integrity'])
        self.assertFalse(local_gate_summary(rows+[{'gate':'unexpected','status':'passed'}])['passed'])
        self.assertFalse(local_gate_summary([dict(row,status='blocked') if row['gate']=='bandit' else row for row in rows])['passed'])

    def test_shipped_deployment_versions(self):
        root=Path(__file__).resolve().parents[1]
        self.assertEqual(check(root,release.VERSION)['status'],'passed')

    def test_missing_duplicate_and_stale_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name, value in {
                'README.md':'# DataManOne v'+release.VERSION,
                'deploy/helm/datamanone/Chart.yaml':'version: '+release.VERSION+'\\nappVersion: "'+release.VERSION+'"',
                'deploy/helm/datamanone/values.yaml':'image: datamanone:'+release.VERSION,
                'deploy/kubernetes/web.yaml':'    image: datamanone:'+release.VERSION,
            }.items():
                path=root/name
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text(value.replace('\\n','\n'),encoding='utf-8')
            self.assertEqual(check(root,release.VERSION)['status'],'passed')
            values=root/'deploy/helm/datamanone/values.yaml'
            values.write_text('image: datamanone:old\n',encoding='utf-8')
            self.assertEqual(check(root,release.VERSION)['status'],'failed')
            values.write_text(('image: datamanone:'+release.VERSION+'\n')*2,encoding='utf-8')
            self.assertEqual(check(root,release.VERSION)['status'],'failed')
            values.unlink()
            self.assertEqual(check(root,release.VERSION)['status'],'failed')

    def test_post_validation_source_mutation_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'source'; root.mkdir()
            file=root/'source.txt'; file.write_text('original',encoding='utf-8')
            (root/release.MANIFEST).write_bytes(release.canonical(release.manifest(root)))
            def mutate(*args):
                file.write_text('changed',encoding='utf-8')
                return {'gates':[]}
            with patch('operations.production_gate.command_gate',side_effect=lambda name,*args:{'gate':name,'status':'passed'}), patch('operations.production_gate.required_dependencies',return_value={'gate':'base_dependency_versions','status':'passed'}), patch('operations.production_gate.validate_release.run',side_effect=mutate), patch('operations.production_gate.security_review.run',return_value={'gates':[]}), patch('operations.production_gate.release.environment_sbom',return_value={}):
                report=evaluate(root,Path(tmp)/'evidence')
            self.assertIn('final_source_integrity',report['local_gate_summary']['failed'])
            self.assertFalse(report['local_gates_passed'])
            self.assertFalse(report['production_approved'])
