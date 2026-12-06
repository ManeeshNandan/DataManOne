import tempfile
import unittest
from pathlib import Path

from operations import release, upgrade_plan
from operations.deployment_contract import check


class FinalReleaseTests(unittest.TestCase):
    def test_final_version_contract(self):
        self.assertEqual(release.VERSION,'1.0.0')
        self.assertEqual(check(Path(__file__).resolve().parents[1],release.VERSION)['status'],'passed')

    def test_rc61_to_final_same_schema_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            old,new=(Path(tmp)/name for name in ('old','new'))
            for root,version in ((old,'1.0.0-rc.61'),(new,'1.0.0')):
                root.mkdir()
                (root/'requirements.txt').write_text('Django\n')
                (root/'app.py').write_text(version)
                (root/release.MANIFEST).write_bytes(release.canonical({**release.manifest(root),'version':version}))
            result=upgrade_plan.compatibility(old,new)
            self.assertEqual(result['previous'],'1.0.0-rc.61')
            self.assertEqual(result['candidate'],'1.0.0')
            self.assertTrue(result['same_schema_code_switch_candidate'])
            self.assertEqual(result['changed_contract_files'],[])
            self.assertFalse(result['production_approved'])

    def test_unrecognized_versions_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'app.py').write_text('synthetic')
            for version in ('1.0.0-rc.0','1.0.0-preview','1.0.0+unreviewed','1.0.1','v1.0.0'):
                (root/release.MANIFEST).write_bytes(release.canonical({**release.manifest(root),'version':version}))
                with self.subTest(version=version),self.assertRaises(ValueError):
                    upgrade_plan.verified_manifest(root)
