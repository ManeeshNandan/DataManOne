"""Bounded semantic checks for the original CI report archives.

These checks confirm selected lab assertions, never external production approval.
"""
import stat
import zipfile

from engine.strict_json import decode
from operations.validate_release import STEPS

MAX_REPORT = 2 * 1024 * 1024

CONNECTORS = {
    'kafka-secure-evidence': ('dmo-kafka-secure-evidence.json',
        {'brokers':3,'replication_factor':3,'min_in_sync_replicas':2,'client_mtls':True,
         'tls_negative_checks_per_broker':3,'tls_brokers_checked':3,
         'acl_visibility_initial':True,'acl_visibility_failover':True,'acl_visibility_rejoin':True,
         'explicit_ingress_topic_denial':True,
         'missing_client_certificate_denied':True,'untrusted_ca_denied':True,'wrong_hostname_denied':True,
         'foreign_topic_write_denied':True,'reader_write_denied':True,'ingress_client_denial_propagated':True,
         'leader_loss_recovered':True,'replica_rejoined':True,'ordered_records_verified':7,
         'inter_broker_tls_qualified':True,'controller_tls_qualified':True,
         'internal_endpoints_checked':6,'internal_negative_checks_per_endpoint':4,
         'distinct_node_identities':True,'foreign_client_ca_rejected':True,
         'internal_tls_during_failover':True,'internal_tls_after_rejoin':True,
         'writer_principal_rotation':True,'replacement_write_before_retirement':True,
         'retired_principal_acl_removed':True,'retired_principal_denied_on_all_brokers':True,
         'retired_certificate_still_authenticates':True,'retired_ingress_write_denied':True,
         'replacement_write_after_retirement':True,'replacement_foreign_topic_denied':True,
         'active_old_producer_pre_retirement_write':True,'same_producer_retirement_denied':True,
         'denied_records_absent':True,'continuous_tcp_session_qualified':False,
         'expired_client_denied':True,'future_client_denied':True,'foreign_same_principal_denied':True,
         'invalid_client_endpoints_checked':3,'invalid_client_cases_per_endpoint':3,
         'valid_writer_after_invalid_clients':True,
         'certificate_revocation_qualified':False,'ca_rotation_qualified':False,
         'cross_host_qualified':False}),
    'mariadb-native-connector-evidence': ('dmo-mariadb-evidence.json',
        {'format':'mariadb-utc-csv','unique_events':6,'replayed_events':6,
         'table_read_detected':True,'table_write_detected':True,'policy_alert':True,'query_marker_excluded':True}),
    'clickhouse-native-connector-evidence': ('dmo-clickhouse-evidence.json',
        {'unique_events':3,'replayed_events':3,'policy_alert':True,'query_marker_excluded':True}),
    'mysql-community-connector-evidence': ('dmo-mysql-evidence.json',
        {'format':'mysql-general-json','unique_events':13,'replayed_events':13,
         'received_statements_detected':True,'outcome_not_inferred':True,'policy_alert':True,'query_marker_excluded':True}),
    'sqlserver-native-connector-evidence': ('dmo-sqlserver-evidence.json',
        {'unique_events':3,'replayed_events':3,'policy_alert':True,'query_marker_excluded':True,
         'permission_check_not_execution':True}),
    'oracle-native-connector-evidence': ('dmo-oracle-evidence.json',
        {'unique_events':3,'replayed_events':3,'policy_alert':True,'query_marker_excluded':True,'return_code_mapping':True}),
    'mongodb-profile-connector-evidence': ('dmo-mongo-evidence.json',
        {'format':'mongo-profile-json','unique_events':4,'replayed_events':4,'crud_detected':True,
         'outcome_not_inferred':True,'policy_alert':True,'query_marker_excluded':True}),
    'redis-acl-connector-evidence': ('dmo-redis-evidence.json',
        {'initial_observations':4,'replayed_observations':4,'new_aggregate_observations':1,
         'auth_command_key_channel':True,'policy_alert':True,'source_tls_verified':True,
         'wrong_hostname_rejected':True,'untrusted_certificate_rejected':True,
         'raw_marker_excluded':True,'source_log_preserved':True}),
    'kafka-ingress-evidence': ('dmo-kafka-evidence.json',
        {'broker_accepted':2,'stored_events':2,'replayed_after_db_commit':1,'malformed_offset_retained':True}),
    'smtp-notification-evidence': ('dmo-smtp-evidence.json',
        {'smtp_starttls':True,'temporary_rejection_retried':True,'stable_message_reference':True,
         'stale_recipient_deferred':True,'raw_marker_excluded':True,'plaintext_rejected':True}),
    'kafka-replication-evidence': ('dmo-kafka-replication-evidence.json',
        {'brokers':3,'replication_factor':3,'min_in_sync_replicas':2,'leader_loss_recovered':True,
         'acknowledged_during_outage':True,'replica_rejoined':True,'ordered_records_verified':3,
         'tls_qualified':False,'acl_qualified':False,'cross_host_qualified':False}),
}
DEVELOPMENT = ('dmo-signature-evidence.json','dmo-python-sbom.json','dmo-deployment-contract.json',
               'dmo-release-validation.json','dmo-django-benchmark.json')
DEPENDENCY = ('dmo-pip-audit.json','dmo-locked-audit.json')
SECURITY = ('bandit.json','pip-audit.json','security-review.json')
NATIVE = ('dmo-native-evidence.json','dmo-gateway-evidence.json','dmo-native-qualification.json')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fields(row, expected):
    require(isinstance(row,dict), 'Expected report object')
    for key,value in expected.items():
        require(key in row and type(row[key]) is type(value) and row[key]==value,
                'Unexpected report assertion: '+key)


def reports(archive, names):
    """Require exact flat member names, bounded sizes and strict JSON; no extraction."""
    with zipfile.ZipFile(archive) as zipped:
        members = zipped.infolist()
        require(len(members)==len(names) and {item.filename for item in members}==set(names),
                'Missing, duplicate or unexpected report archive member')
        result = {}
        for item in members:
            mode = (item.external_attr >> 16) & 0o170000
            require(not item.is_dir() and mode in (0,stat.S_IFREG)
                    and not item.flag_bits & 1 and 0 < item.file_size <= MAX_REPORT,
                    'Invalid report archive member')
            with zipped.open(item) as stream:
                result[item.filename] = decode(stream.read(MAX_REPORT+1),max_bytes=MAX_REPORT,max_nodes=150000)
        return result


def gates(row, expected, approved_key=None):
    fields(row,{'production_approved':False})
    if approved_key:
        fields(row,{approved_key:True})
    rows = row.get('gates')
    require(isinstance(rows,list) and len(rows)==len(expected)
            and all(isinstance(item,dict) and isinstance(item.get('gate'),str) for item in rows),
            'Incomplete gate report')
    indexed = {item['gate']:item for item in rows}
    require(set(indexed)==set(expected),'Unexpected or duplicate gate')
    for name,status in expected.items():
        fields(indexed[name],{'status':status})
        if status=='passed' and name!='limited_ast_review':
            fields(indexed[name],{'returncode':0})
    return indexed


def audit(row):
    require(isinstance(row,dict) and isinstance(row.get('dependencies'),list)
            and bool(row['dependencies']), 'Missing dependency inventory')
    fields(row,{'fixes':[]})
    seen = set()
    for dep in row['dependencies']:
        require(isinstance(dep,dict) and isinstance(dep.get('name'),str) and bool(dep['name'])
                and isinstance(dep.get('version'),str) and bool(dep['version'])
                and dep['name'].lower() not in seen and 'skip_reason' not in dep,
                'Missing, duplicate or skipped dependency')
        fields(dep,{'vulns':[]})
        seen.add(dep['name'].lower())


def validate_archive(label, archive, version, manifest, native_result=None):
    if label in CONNECTORS:
        name,expected = CONNECTORS[label]
        fields(reports(archive,(name,))[name],{'status':'passed','production_approved':False,**expected})
    elif label=='development-release-evidence':
        r=reports(archive,DEVELOPMENT)
        fields(r[DEVELOPMENT[0]],{'status':'passed','version':version,'manifest_sha256':manifest,
               'ephemeral_signing_key':True,'publisher_fingerprint_pin_checked':True,
               'wrong_fingerprint_rejected':True,'modified_manifest_signature_rejected':True,
               'publisher_authenticated':False,'production_approved':False})
        sbom=r[DEVELOPMENT[1]]
        fields(sbom,{'bomFormat':'CycloneDX','specVersion':'1.5'})
        require(isinstance(sbom.get('components'),list) and bool(sbom['components'])
                and isinstance(sbom.get('metadata'),dict),'Missing SBOM inventory')
        fields(sbom['metadata'].get('component'),{'name':'DataManOne','version':version})
        fields(r[DEVELOPMENT[2]],{'gate':'deployment_version_consistency','status':'passed','failures':[]})
        gates(r[DEVELOPMENT[3]],{name:'passed' for name,_ in STEPS},'development_gates_passed')
        fields(r[DEVELOPMENT[4]],{'events':1000,'accepted':1000,'stored_unique':1000,'retry_duplicates':1})
    elif label=='dependency-audit':
        for row in reports(archive,DEPENDENCY).values():
            audit(row)
    elif label=='source-security-review':
        r=reports(archive,SECURITY)
        fields(r[SECURITY[0]],{'errors':[],'results':[]})
        audit(r[SECURITY[1]])
        rows=gates(r[SECURITY[2]],{'limited_ast_review':'passed','bandit':'passed',
                                  'pip_audit':'passed','independent_vapt':'not_run'})
        fields(rows['limited_ast_review'],{'findings':[]})
    elif label=='native-production-lab-evidence':
        r=reports(archive,NATIVE)
        require(isinstance(native_result,dict) and native_result==r[NATIVE[2]],'Native qualification summary mismatch')
        fields(r[NATIVE[1]],{'status':'passed','approved_queries':True,'unapproved_queries_denied':True,
               'organisation_scope':True,'certificate_identity':True,'role_masks':True,
               'privileged_backend_denied':True,'wrong_backend_hostname_denied':True,'production_approved':False})
    else:
        raise ValueError('Unknown artifact contract')
