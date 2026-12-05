"""RC32 native protection SQL contract; live qualification is in dam tests."""
import unittest
from enterprise.protection import protection_sql


class ProtectionPlanTests(unittest.TestCase):
    def test_effective_privileges_checked_before_commit(self):
        plan = protection_sql('source', 'records', 'safe', 'masked', 'Reader',
                              {'id': 'pass', 'private': 'redact'})
        self.assertIn('SET LOCAL search_path = pg_catalog;', plan)
        self.assertIn("rolname = 'Reader'", plan)
        self.assertIn('pg_catalog.pg_auth_members', plan)
        self.assertIn('pg_catalog.has_any_column_privilege', plan)
        self.assertIn('pg_catalog.has_table_privilege', plan)
        self.assertIn('pg_catalog.has_schema_privilege', plan)
        self.assertIn("WHERE nspname = 'safe'", plan)
        self.assertLess(plan.index('DO $dmo_protection$'), plan.index('COMMIT;'))
        self.assertIn('OFFSET 0;', plan)

    def test_mixed_case_schema_uses_exact_catalog_name(self):
        plan = protection_sql('Source', 'Records', 'ProtectedSchema', 'Masked', 'Reader', {'id': 'pass'})
        self.assertIn("WHERE nspname = 'ProtectedSchema'", plan)
        self.assertIn('CREATE VIEW "ProtectedSchema"."Masked"', plan)

    def test_role_literal_cannot_contain_sql(self):
        with self.assertRaises(ValueError):
            protection_sql('source', 'records', 'safe', 'masked', "reader'bad",
                           {'id': 'pass'})
