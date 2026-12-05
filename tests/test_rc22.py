import unittest
from operations.capacity import measure
from operations.native_evidence import validate
from test_rc20 import fixture, VERSION, COMMIT, MANIFEST


class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.before = {'events': 10, 'event_bytes': 100, 'database_bytes': 1000, 'wal_position': 500}
        self.after = {'events': 20, 'event_bytes': 400, 'database_bytes': 1500, 'wal_position': 2000}

    def test_observed_growth(self):
        report = measure(self.before, self.after, 10)
        self.assertEqual(report['observed_event_relation_bytes_per_event'], 30)
        self.assertEqual(report['wal_position_growth_bytes'], 1500)
        self.assertFalse(report['production_capacity_verified'])

    def test_count_mismatch(self):
        with self.assertRaises(ValueError): measure(self.before, self.after, 11)

    def test_invalid_snapshot(self):
        for field, value in [('events', True), ('event_bytes', -1), ('wal_position', 2**63), ('database_bytes', 1)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                measure(self.before, {**self.after, field: value}, 10)

    def test_database_can_shrink(self):
        self.assertEqual(measure(self.before, {**self.after, 'database_bytes': 900}, 10)['database_growth_bytes'], -100)

    def test_inconsistent_evidence_rejected(self):
        report = fixture()
        report['capacity']['event_relation_growth_bytes'] += 1
        self.assertIn('capacity.consistency', validate(report, VERSION, MANIFEST, COMMIT, 19)['failed_fields'])

    def test_missing_evidence_rejected(self):
        report = fixture()
        del report['capacity']
        self.assertIn('capacity.measurement', validate(report, VERSION, MANIFEST, COMMIT, 19)['failed_fields'])
