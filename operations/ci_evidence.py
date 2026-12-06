"""Consolidate exact-commit GitHub CI metadata and original artifact archives offline.

Use only metadata retrieved independently from GitHub. Consistency is not
publisher authentication, a signature, or approval for production.
"""
import argparse
import json
from pathlib import Path
import re
import zipfile

from engine.strict_json import decode
from operations import release, native_evidence
from operations.locked_profile import read_lock
from operations.ci_report_contract import validate_archive

CONTRACT = {
    'tests': ('Tests', '.github/workflows/test.yml',
              ('test', 'postgres-integration', 'mariadb-audit-integration',
               'clickhouse-audit-integration', 'mysql-community-integration',
               'sqlserver-audit-integration', 'oracle-audit-integration',
               'mongodb-profile-integration', 'redis-acl-integration',
               'kafka-ingress-integration', 'smtp-notification-integration',
               'kafka-replication-integration', 'kafka-secure-integration'),
              ('mariadb-native-connector-evidence', 'clickhouse-native-connector-evidence',
               'mysql-community-connector-evidence', 'sqlserver-native-connector-evidence',
               'oracle-native-connector-evidence', 'mongodb-profile-connector-evidence',
               'redis-acl-connector-evidence', 'kafka-ingress-evidence',
               'smtp-notification-evidence', 'kafka-replication-evidence', 'kafka-secure-evidence')),
    'release': ('Release validation', '.github/workflows/release-validation.yml',
                ('release-checks', 'dependency-audit', 'source-security-review'),
                ('development-release-evidence', 'dependency-audit', 'source-security-review')),
    'native': ('Native production lab', '.github/workflows/native-qualification.yml',
               ('ubuntu-native-postgres',), ('native-production-lab-evidence',)),
}
MAX_METADATA = 2 * 1024 * 1024
MAX_ARCHIVE = 64 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_repository(repository):
    """Accept one owner and one repository; never URL or dot-path components."""
    return (isinstance(repository,str)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}',repository) is not None
            and repository.split('/')[1] not in ('.','..'))


def positive(value):
    return type(value) is int and value > 0


def object_json(path):
    require(path.is_file() and not path.is_symlink(), 'Metadata must be a regular file')
    with path.open('rb') as stream:
        row = decode(stream.read(MAX_METADATA+1), max_bytes=MAX_METADATA)
    require(isinstance(row, dict), 'Expected metadata object')
    return row


def named_records(envelope, key, expected):
    rows = envelope.get(key)
    require(isinstance(rows, list) and type(envelope.get('total_count')) is int
            and envelope['total_count'] == len(rows) == len(expected), 'Incomplete metadata record set')
    require(all(isinstance(row, dict) and isinstance(row.get('name'), str)
                and positive(row.get('id')) for row in rows), 'Invalid metadata record')
    records = {row['name']:row for row in rows}
    require(set(records)==set(expected) and len(records)==len(rows)
            and len({row['id'] for row in rows})==len(rows), 'Unexpected or duplicate metadata record')
    return records


def workflow_metadata(root, key, repository, commit):
    name, path, expected_jobs, expected_artifacts = CONTRACT[key]
    run = object_json(root/'run.json')
    require(positive(run.get('id')) and type(run.get('run_attempt')) is int
            and run['run_attempt']==1, 'Expected first-attempt workflow run')
    require(run.get('name')==name and run.get('path')==path and run.get('head_sha')==commit
            and run.get('event')=='push' and run.get('status')=='completed'
            and run.get('conclusion')=='success', 'Workflow identity or success mismatch')
    for field in ('repository','head_repository'):
        row = run.get(field)
        require(isinstance(row,dict) and row.get('full_name')==repository
                and positive(row.get('id')), 'Workflow repository mismatch')
    repo_id = run['repository']['id']
    require(run['head_repository']['id']==repo_id, 'Foreign head repository')
    jobs = named_records(object_json(root/'jobs.json'),'jobs',expected_jobs)
    for row in jobs.values():
        require(row.get('run_id')==run['id'] and type(row.get('run_attempt')) is int
                and row['run_attempt']==1 and row.get('head_sha')==commit
                and row.get('status')=='completed' and row.get('conclusion')=='success',
                'Job identity or success mismatch')
    artifacts = named_records(object_json(root/'artifacts.json'),'artifacts',expected_artifacts)
    for row in artifacts.values():
        origin = row.get('workflow_run')
        digest = row.get('digest')
        require(row.get('expired') is False and isinstance(origin,dict)
                and origin.get('id')==run['id'] and origin.get('head_sha')==commit
                and origin.get('repository_id')==repo_id and origin.get('head_repository_id')==repo_id,
                'Artifact expired or belongs to another run')
        require(isinstance(digest,str) and re.fullmatch(r'sha256:[0-9a-f]{64}',digest),
                'Missing archive digest')
        require(positive(row.get('size_in_bytes')) and row['size_in_bytes'] <= MAX_ARCHIVE,
                'Invalid artifact metadata size')
    return run, jobs, artifacts


def check_workflow(root, key, repository, commit):
    run, jobs, artifacts = workflow_metadata(root,key,repository,commit)
    archive_paths = {}
    for label,row in artifacts.items():
        archive = root/(str(row['id'])+'.zip')
        digest = row['digest']
        require(archive.is_file() and not archive.is_symlink()
                and archive.stat().st_size==row['size_in_bytes'], 'Invalid artifact archive size')
        require(release.digest(archive)==digest[7:], 'Artifact archive digest mismatch')
        archive_paths[label] = archive
    return {'run_id':run['id'], 'jobs':len(jobs), 'artifacts':len(artifacts)}, archive_paths


def native_report(archive):
    # Never extract untrusted archive contents to the filesystem.
    with zipfile.ZipFile(archive) as zipped:
        matches = [info for info in zipped.infolist() if info.filename=='dmo-native-evidence.json']
        require(len(matches)==1 and 0 < matches[0].file_size <= 65536, 'Missing or oversized native report')
        with zipped.open(matches[0]) as stream:
            return decode(stream.read(65537),max_bytes=65536)


def evaluate(source, evidence, repository, commit):
    require(isinstance(commit,str) and re.fullmatch(r'[0-9a-f]{40}',commit), 'Invalid expected commit')
    require(valid_repository(repository),
            'Invalid expected repository')
    source, evidence = Path(source), Path(evidence)
    release.verify(source)
    manifest = release.digest(source/release.MANIFEST)
    workflows = {}
    for key in CONTRACT:
        workflows[key], archives = check_workflow(evidence/key,key,repository,commit)
        result = None
        if key=='native':
            report = native_report(archives['native-production-lab-evidence'])
            result = native_evidence.validate(report,release.VERSION,manifest,commit,
                                             len(read_lock(source/'locks/native-ubuntu24-py312.txt')))
            require(result['native_evidence_consistent'], 'Native evidence inconsistent')
        for label,archive in archives.items():
            validate_archive(label,archive,release.VERSION,manifest,result)
    require(len({row['run_id'] for row in workflows.values()})==len(CONTRACT),
            'Duplicate workflow run')
    return {'version':release.VERSION,'git_commit':commit,'manifest_sha256':manifest,
            'repository':repository,'workflows':workflows,'ci_evidence_consistent':True,
            'report_contracts_checked':sum(row['artifacts'] for row in workflows.values()),
            'publisher_authenticated':False,'production_approved':False,
            'scope':'Offline CI metadata, archive and selected report assertion consistency; independently retrieve inputs from GitHub'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence',required=True)
    parser.add_argument('--repository',default='ManeeshNandan/DataManOne')
    parser.add_argument('--commit',required=True)
    parser.add_argument('--out',required=True)
    args = parser.parse_args()
    try:
        result = evaluate(Path(__file__).resolve().parents[1],args.evidence,args.repository,args.commit)
    except (ValueError, OSError, zipfile.BadZipFile, RuntimeError):
        print('CI evidence rejected: inspect source, exact-run metadata and original archives.')
        return 1
    with Path(args.out).open('x',encoding='utf-8') as stream:
        json.dump(result,stream,indent=2)
    print('CI evidence consistent; no production approval or publisher authentication.')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
