import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from operations import release
from operations.production_gate import evaluate, integrity_gate, command_gate, required_dependencies, EXTERNAL_GATES
from operations.preflight import check
from operations.native_install import environment_errors


class ProductionGateTests(unittest.TestCase):
    def fixture(self, root):
        root.mkdir()
        (root/'source.txt').write_text('release fixture')
        (root/release.MANIFEST).write_bytes(release.canonical(release.manifest(root)))

    def test_manifest_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source'; self.fixture(root)
            self.assertEqual(integrity_gate(root)['status'],'passed')
            (root/'source.txt').write_text('tampered')
            self.assertEqual(integrity_gate(root)['status'],'failed')

    def test_tampered_release_never_executes_gates(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source'; self.fixture(root); (root/'source.txt').unlink()
            with patch('operations.production_gate.command_gate') as execute:
                report=evaluate(root,Path(d)/'evidence')
            execute.assert_not_called()
            self.assertFalse(report['production_approved']); self.assertFalse(report['local_gates_passed'])
            self.assertIsNone(report['manifest_sha256'])

    def test_evidence_cannot_mutate_source(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source'; self.fixture(root)
            with self.assertRaises(ValueError): evaluate(root,root/'evidence')
            self.assertFalse((root/'evidence').exists())

    def test_existing_evidence_never_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source'; self.fixture(root); out=Path(d)/'evidence'; out.mkdir()
            (out/'production-gates.json').write_text('previous')
            with self.assertRaises(FileExistsError): evaluate(root,out)
            self.assertEqual((out/'production-gates.json').read_text(),'previous')

    def test_local_passes_do_not_establish_production_approval(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source'; self.fixture(root)
            with patch('operations.production_gate.command_gate',side_effect=lambda name,*args:{'gate':name,'status':'passed'}), \
                 patch('operations.production_gate.validate_release.run',return_value={'gates':[{'gate':'standalone','status':'passed'}]}), \
                 patch('operations.production_gate.security_review.run',return_value={'gates':[{'gate':'bandit','status':'passed'}]}), \
                 patch('operations.production_gate.release.environment_sbom',return_value={}):
                report=evaluate(root,Path(d)/'evidence')
            states={r['gate']:r['status'] for r in report['gates']}
            self.assertEqual(states['publisher_signature'],'blocked')
            self.assertFalse(report['local_gates_passed']);self.assertFalse(report['production_approved'])
            self.assertTrue(all(states[g]=='not_run' for g in EXTERNAL_GATES))
            self.assertEqual(report['manifest_sha256'],release.digest(root/release.MANIFEST))

    def test_command_status(self):
        with patch('operations.production_gate.subprocess.run',return_value=SimpleNamespace(returncode=1)):
            self.assertEqual(command_gate('x',[],'.',{},10)['status'],'failed')
        with patch('operations.production_gate.subprocess.run',side_effect=OSError):
            self.assertEqual(command_gate('x',[],'.',{},10)['status'],'blocked')

    def test_native_requires_mfa_and_monitoring(self):
        errors=environment_errors({},'example.org')
        self.assertIn('Default native production profile requires local MFA',errors)
        self.assertIn('Metrics token must be 32–256 URL-safe characters',errors)

    def test_insecure_production_values(self):
        errors=check({'DMO_SECRET_KEY':'django-insecure'+'x'*60,'DMO_ALLOWED_HOSTS':'site.example.org,https://bad.example.org','DMO_DB_SSLROOTCERT':'relative.pem'})
        self.assertTrue(any('secret key' in x for x in errors))
        self.assertIn('Configure explicit allowed hosts',errors)
        self.assertIn('Configure readable PostgreSQL CA file',errors)

    def test_base_dependency_check_detects_missing_and_incompatible(self):
        from importlib.metadata import PackageNotFoundError
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); (root/'requirements.txt').write_text('Present>=2\nMissing>=1\nOld>=2\n')
            def version(name):
                if name=='Missing': raise PackageNotFoundError(name)
                return '2.1' if name=='Present' else '1.0'
            with patch('operations.production_gate.metadata.version',side_effect=version):
                result=required_dependencies(root)
            self.assertEqual(result['status'],'failed')
            self.assertEqual(result['missing'],['Missing'])
            self.assertEqual(result['incompatible'],['Old'])
