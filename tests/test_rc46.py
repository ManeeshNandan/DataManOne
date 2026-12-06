import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from operations import upgrade_plan


class ReviewedTransitionTests(unittest.TestCase):
    def manifests(self):
        return ({'version':'1.0.0-rc.43','files':{p:{'sha256':a} for p,(a,b) in upgrade_plan.REVIEWED_SETTINGS.items()}},
                {'version':'1.0.0-rc.46','files':{p:{'sha256':b} for p,(a,b) in upgrade_plan.REVIEWED_SETTINGS.items()}})

    def plan(self, old, new, opt_in=False):
        with patch('operations.upgrade_plan.verified_manifest',side_effect=[old,new]):
            return upgrade_plan.compatibility(Path('old'),Path('new'),opt_in)

    def test_explicit_review_only(self):
        old,new=self.manifests()
        self.assertFalse(self.plan(old,new)['same_schema_code_switch_candidate'])
        result=self.plan(old,new,True)
        self.assertTrue(result['same_schema_code_switch_candidate'])
        self.assertTrue(result['reviewed_settings_transition'])
        self.assertEqual(result['changed_contract_files'],['config/settings.py'])
        self.assertFalse(result['production_approved'])
        new['version']='1.0.0-rc.47'
        self.assertTrue(self.plan(old,new,True)['reviewed_settings_transition'])

    def test_rejects_other_versions_or_hashes_or_contract_changes(self):
        old,new=self.manifests()
        for field in ('config/settings.py','operations/preflight.py'):
            altered=copy.deepcopy(new)
            altered['files'][field]['sha256']='0'*64
            self.assertFalse(self.plan(old,altered,True)['same_schema_code_switch_candidate'])
        altered=copy.deepcopy(new)
        altered['version']='1.0.0-rc.48'
        self.assertFalse(self.plan(old,altered,True)['same_schema_code_switch_candidate'])
        altered=copy.deepcopy(new)
        altered['files']['dam/migrations/9999_new.py']={'sha256':'0'*64}
        self.assertFalse(self.plan(old,altered,True)['same_schema_code_switch_candidate'])
