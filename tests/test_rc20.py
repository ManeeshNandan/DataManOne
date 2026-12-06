import unittest
from operations.native_evidence import validate
from operations.capacity import measure
from operations.burst_capacity import metrics
from operations.recovery import RELATION_COUNTS, RELATION_FAILURES

VERSION = '1.0.0-rc.20'
COMMIT = 'a' * 40
MANIFEST = 'b' * 64


def fixture():
    return {
        'version': VERSION, 'git_commit': COMMIT, 'manifest_sha256': MANIFEST,
        'native_installer': 'passed', 'https': 'passed', 'native_pgaudit': 'passed',
        'status': 'lab_restore_completed', 'restored_event_digest_match': True,
        'production_approved': False, 'application_validated': False,
        'restored_event_count': 16675, 'counts': {'events': 16675},
        'restored_relationship_integrity': True,
        'pitr_rehearsal': {'status':'passed','source_markers':3,'restored_markers':2,'production_approved':False,
                           **dict.fromkeys(('base_backup_verified','archived_wal_verified','named_target_paused','post_target_write_excluded','event_digest_match','same_cluster_identity','read_only_recovery','recovery_copy_stopped','source_still_primary'),True)},
        'database_role_boundary': dict.fromkeys(('baseline_passed','direct_createdb_denied','transitive_cluster_role_denied','revocation_recheck_passed'),True),
        'restored_relations': {**dict.fromkeys(RELATION_COUNTS, 1), **dict.fromkeys(RELATION_FAILURES, 0)},
        'capacity': measure({'events': 675, 'event_bytes': 100000, 'database_bytes': 2000000, 'wal_position': 1000000}, {'events': 12675, 'event_bytes': 5000000, 'database_bytes': 9000000, 'wal_position': 10000000}, 12000),
        'bounded_load': {'unique_events': 400, 'concurrent_clients': 4},
        'reliability': {'unique_events': 12000, 'replayed_events': 400, 'concurrent_clients': 4,
                        'outage_buffered_and_recovered': 250, 'production_capacity_verified': False},
        'burst_workload': metrics([100.0]*40,[20.0]*4,2.0,.2),
        'burst_capacity': measure({'events':12675,'event_bytes':5000000,'database_bytes':9000000,'wal_position':10000000},
                                  {'events':16675,'event_bytes':6000000,'database_bytes':11000000,'wal_position':13000000},4000),
        'burst_asset_integrity': True,
        'upgrade': {'candidate': VERSION, 'previous':'1.0.0-rc.46',
                    'changed_contract_files':[], 'reviewed_settings_transition':False,
                    'same_schema_code_switch_candidate': True,
                    'rollback_and_reupgrade': 'passed', 'publisher_authenticated': False, 'production_approved': False},
        'locked_dependencies': {'passed': True, 'locked_packages': 19, 'missing': [], 'unexpected': [], 'mismatched': []},
        'https_security': {'status': 'passed', 'http_security_checks': 8, 'independent_vapt': False},
        'authenticated_portal': {'status': 'passed', **{key: True for key in ['primary_auth_mfa_gate', 'enrollment_material_hidden', 'secure_session_cookie', 'mfa_session_rotated', 'totp_replay_rejected', 'unprovisioned_denied', 'tenant_list_and_csv_isolation', 'foreign_asset_denied', 'foreign_org_switch_denied', 'viewer_restrictions']}},
        'ha_rehearsal': {'status': 'passed', 'physical_replication': True, 'old_primary_stopped': True,
                         'promoted_standby': True, 'application_tls_reconnect': True, 'event_digest_match': True,
                         'heartbeat_write': True, 'external_fencing_verified': False, 'production_approved': False},
    }


class NativeEvidenceTests(unittest.TestCase):
    def check(self, report):
        return validate(report, VERSION, MANIFEST, COMMIT, 19)

    def test_complete_report_not_production_approval(self):
        result = self.check(fixture())
        self.assertTrue(result['native_evidence_consistent'])
        self.assertFalse(result['production_approved'])

    def test_wrong_release_identity(self):
        for field in ('version', 'git_commit', 'manifest_sha256'):
            report = fixture()
            report[field] = 'other'
            self.assertIn(field, self.check(report)['failed_fields'])

    def test_missing_required_section(self):
        report = fixture()
        del report['ha_rehearsal']
        self.assertFalse(self.check(report)['native_evidence_consistent'])

    def test_restore_count_mismatch(self):
        report = fixture()
        report['counts']['events'] -= 1
        self.assertIn('counts.events', self.check(report)['failed_fields'])

    def test_restore_relation_evidence_required(self):
        report = fixture()
        del report['restored_relations']
        self.assertIn('restored_relations', self.check(report)['failed_fields'])
        report = fixture()
        report['restored_relations']['event_collector_mismatches'] = 1
        self.assertIn('restored_relations', self.check(report)['failed_fields'])

    def test_database_role_boundary_evidence_required(self):
        report=fixture()
        report['database_role_boundary']['transitive_cluster_role_denied']=False
        self.assertIn('database_role_boundary.transitive_cluster_role_denied',self.check(report)['failed_fields'])
        del report['database_role_boundary']
        self.assertIn('database_role_boundary.baseline_passed',self.check(report)['failed_fields'])

    def test_pitr_evidence_required(self):
        report=fixture()
        del report['pitr_rehearsal']
        self.assertIn('pitr_rehearsal.status',self.check(report)['failed_fields'])
        for field,value in [('restored_markers',3),('post_target_write_excluded',False),
                            ('read_only_recovery',1),('production_approved',True)]:
            report=fixture()
            report['pitr_rehearsal'][field]=value
            self.assertIn('pitr_rehearsal.'+field,self.check(report)['failed_fields'])

    def test_boolean_is_not_integer(self):
        report = fixture()
        report['ha_rehearsal']['old_primary_stopped'] = 1
        self.assertIn('ha_rehearsal.old_primary_stopped', self.check(report)['failed_fields'])

    def test_false_approval_rejected(self):
        report = fixture()
        report['production_approved'] = True
        self.assertIn('production_approved', self.check(report)['failed_fields'])

    def test_failed_and_nonobject_reports(self):
        for report in ({'status': 'failed', 'phase': 'recovery'}, [], None):
            self.assertFalse(self.check(report)['native_evidence_consistent'])
