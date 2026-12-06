import copy
import unittest
from operations.burst_capacity import metrics, validate, source_id
from test_rc20 import fixture, VERSION, MANIFEST, COMMIT
from operations.native_evidence import validate as validate_native


class BurstTests(unittest.TestCase):
    def test_rates_percentiles_and_identity(self):
        report=metrics(list(range(1,41)),[1,2,3,4],2.0,.1)
        self.assertEqual(report['new_events_per_second'],2000)
        self.assertEqual(report['new_latency'],{'p50_ms':20,'p95_ms':38,'p99_ms':40})
        self.assertEqual(report['replay_events_per_second'],4000)
        self.assertEqual(len({source_id(i) for i in range(1000)}),1000)
        validate(report)

    def test_reject_incomplete_or_impossible_measurements(self):
        for new,replay,elapsed in [([1]*39,[1]*4,2),([True]*40,[1]*4,2),
                                   ([float('nan')]*40,[1]*4,2),
                                   ([3000]*40,[1]*4,2),([1]*40,[1]*4,0)]:
            with self.assertRaises(ValueError):metrics(new,replay,elapsed,.1)
        base=metrics([1]*40,[1]*4,2,.1)
        for key,value in [('unique_events',True),('new_events_per_second',1),('production_capacity_verified',True)]:
            row=copy.deepcopy(base)
            row[key]=value
            with self.assertRaises(ValueError):validate(row)

    def test_native_requires_burst_evidence(self):
        report=fixture()
        self.assertTrue(validate_native(report,VERSION,MANIFEST,COMMIT,19)['native_evidence_consistent'])
        report['burst_workload']['new_events_per_second']=0
        self.assertIn('burst_workload.measurement',validate_native(report,VERSION,MANIFEST,COMMIT,19)['failed_fields'])
