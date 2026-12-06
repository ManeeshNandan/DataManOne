"""Fail closed on incomplete or inconsistent native CI evidence; never approve production."""
import argparse
import json
from pathlib import Path
import re
from engine.strict_json import decode
from operations import release
from operations.locked_profile import read_lock
from operations.capacity import measure
from operations.burst_capacity import validate as validate_burst
from operations.recovery import validate_restored_relations


def validate(report, version, manifest_sha256, commit, lock_count):
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or not re.fullmatch(r'[0-9a-f]{64}', manifest_sha256):
        raise ValueError('Invalid expected release identity')
    failures = []

    def require(path, expected):
        value = report
        for key in path.split('.'):
            if not isinstance(value, dict) or key not in value:
                failures.append(path)
                return
            value = value[key]
        if type(value) is not type(expected) or value != expected:
            failures.append(path)

    for path, expected in {
        'version': version, 'manifest_sha256': manifest_sha256, 'git_commit': commit,
        'native_installer': 'passed', 'https': 'passed', 'native_pgaudit': 'passed',
        'status': 'lab_restore_completed', 'restored_event_digest_match': True,
        'restored_relationship_integrity': True,
        'pitr_rehearsal.status': 'passed',
        'pitr_rehearsal.base_backup_verified': True,
        'pitr_rehearsal.archived_wal_verified': True,
        'pitr_rehearsal.named_target_paused': True,
        'pitr_rehearsal.source_markers': 3,
        'pitr_rehearsal.restored_markers': 2,
        'pitr_rehearsal.post_target_write_excluded': True,
        'pitr_rehearsal.event_digest_match': True,
        'pitr_rehearsal.same_cluster_identity': True,
        'pitr_rehearsal.read_only_recovery': True,
        'pitr_rehearsal.recovery_copy_stopped': True,
        'pitr_rehearsal.source_still_primary': True,
        'pitr_rehearsal.production_approved': False,
        'database_role_boundary.baseline_passed': True,
        'database_role_boundary.direct_createdb_denied': True,
        'database_role_boundary.transitive_cluster_role_denied': True,
        'database_role_boundary.revocation_recheck_passed': True,
        'production_approved': False, 'application_validated': False,
        'bounded_load.unique_events': 400, 'bounded_load.concurrent_clients': 4,
        'reliability.unique_events': 12000, 'reliability.replayed_events': 400,
        'reliability.concurrent_clients': 4, 'reliability.outage_buffered_and_recovered': 250,
        'reliability.production_capacity_verified': False,
        'upgrade.candidate': version, 'upgrade.previous': '1.0.0-rc.46',
        'upgrade.changed_contract_files': [],
        'upgrade.reviewed_settings_transition': False,
        'burst_asset_integrity': True,
        'upgrade.same_schema_code_switch_candidate': True, 'upgrade.rollback_and_reupgrade': 'passed',
        'upgrade.publisher_authenticated': False, 'upgrade.production_approved': False,
        'locked_dependencies.passed': True, 'locked_dependencies.locked_packages': lock_count,
        'locked_dependencies.missing': [], 'locked_dependencies.unexpected': [],
        'locked_dependencies.mismatched': [], 'https_security.status': 'passed',
        'https_security.http_security_checks': 8, 'https_security.independent_vapt': False,
        'ha_rehearsal.status': 'passed', 'ha_rehearsal.physical_replication': True,
        'ha_rehearsal.old_primary_stopped': True, 'ha_rehearsal.promoted_standby': True,
        'ha_rehearsal.application_tls_reconnect': True, 'ha_rehearsal.event_digest_match': True,
        'ha_rehearsal.heartbeat_write': True, 'ha_rehearsal.external_fencing_verified': False,
        'ha_rehearsal.production_approved': False,
        'authenticated_portal.status': 'passed',
        'authenticated_portal.primary_auth_mfa_gate': True,
        'authenticated_portal.enrollment_material_hidden': True,
        'authenticated_portal.secure_session_cookie': True,
        'authenticated_portal.mfa_session_rotated': True,
        'authenticated_portal.totp_replay_rejected': True,
        'authenticated_portal.unprovisioned_denied': True,
        'authenticated_portal.tenant_list_and_csv_isolation': True,
        'authenticated_portal.foreign_asset_denied': True,
        'authenticated_portal.foreign_org_switch_denied': True,
        'authenticated_portal.viewer_restrictions': True,
    }.items():
        require(path, expected)
    count = report.get('restored_event_count') if isinstance(report, dict) else None
    if type(count) is not int or count < 16654:
        failures.append('restored_event_count')
    else:
        require('counts.events', count)
    try:
        validate_restored_relations(report['restored_relations'])
    except (KeyError, TypeError, ValueError):
        failures.append('restored_relations')
    try:
        capacity = report['capacity']
        expected_capacity = measure(capacity['before'], capacity['after'], 12000)
        if capacity != expected_capacity:
            failures.append('capacity.consistency')
    except (KeyError, TypeError, ValueError):
        failures.append('capacity.measurement')
    try:
        validate_burst(report['burst_workload'])
        burst = report['burst_capacity']
        if burst != measure(burst['before'],burst['after'],4000):
            failures.append('burst_capacity.consistency')
    except (KeyError,TypeError,ValueError,OverflowError):
        failures.append('burst_workload.measurement')
    return {'version': version, 'git_commit': commit, 'manifest_sha256': manifest_sha256,
            'native_evidence_consistent': not failures, 'failed_fields': failures,
            'scope': 'Consistency check of disposable CI evidence, not independent authentication',
            'production_approved': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    release.verify(root)
    with Path(args.report).open('rb') as stream:
        report = decode(stream.read(65537), max_bytes=65536)
    result = validate(report, release.VERSION, release.digest(root / release.MANIFEST), args.commit,
                      len(read_lock(root / 'locks/native-ubuntu24-py312.txt')))
    with Path(args.out).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('Native evidence consistent' if result['native_evidence_consistent'] else 'Native evidence rejected: ' + ', '.join(result['failed_fields']))
    return 0 if result['native_evidence_consistent'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
