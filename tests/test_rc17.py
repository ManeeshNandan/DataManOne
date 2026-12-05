import tempfile
import unittest
from pathlib import Path
from operations import release, upgrade_plan, recovery
from unittest.mock import patch


class UpgradePlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old, self.new = (Path(tmp.name) / name for name in ('old', 'new'))
        for root, version in ((self.old, '1.0.0-rc.16'), (self.new, '1.0.0-rc.17')):
            root.mkdir()
            (root / 'requirements.txt').write_text('Django\n')
            (root / 'app.py').write_text(version)
            self.manifest(root, version)

    def manifest(self, root, version):
        (root / release.MANIFEST).write_bytes(release.canonical({**release.manifest(root), 'version': version}))

    def test_compatible_code_only_change(self):
        result = upgrade_plan.compatibility(self.old, self.new)
        self.assertTrue(result['same_schema_code_switch_candidate'])
        self.assertFalse(result['production_approved'])

    def test_changed_requirement_blocks(self):
        (self.new / 'requirements.txt').write_text('Other\n')
        self.manifest(self.new, '1.0.0-rc.17')
        self.assertEqual(upgrade_plan.compatibility(self.old, self.new)['changed_contract_files'], ['requirements.txt'])

    def test_added_migration_blocks(self):
        p = self.new / 'dam/migrations/0010_test.py'
        p.parent.mkdir(parents=True)
        p.write_text('synthetic')
        self.manifest(self.new, '1.0.0-rc.17')
        self.assertFalse(upgrade_plan.compatibility(self.old, self.new)['same_schema_code_switch_candidate'])

    def test_tampering_blocks(self):
        (self.new / 'app.py').write_text('tampered')
        with self.assertRaises(ValueError): upgrade_plan.compatibility(self.old, self.new)

    def test_directory_sync_closes_descriptor(self):
        with patch.object(recovery.os, 'open', return_value=12), patch.object(recovery.os, 'fsync', side_effect=OSError), patch.object(recovery.os, 'close') as close:
            with self.assertRaises(OSError): recovery.sync_directory(self.old)
            close.assert_called_once_with(12)
