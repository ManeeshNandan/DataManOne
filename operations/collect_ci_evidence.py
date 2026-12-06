"""Collect original GitHub Actions evidence for a verified exact checkout.

Requires the independently authenticated GitHub CLI (gh). Read-only API calls.
No automatic branch promotion, signature or production approval.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404 - fixed read-only operator CLI commands
import zipfile

from operations import ci_evidence, release
from operations.bounded_transfer import bounded_output

MAX_TOTAL_ARCHIVES = 128 * 1024 * 1024


def executable(name):
    # The operator supplies a trusted installation/PATH. Never search in
    # the inspected checkout or use a relative executable.
    location=shutil.which(name)
    if location is None or not Path(location).is_absolute():
        raise ValueError('Required trusted CLI is unavailable')
    return str(Path(location).resolve(strict=True))


def valid_endpoint(endpoint):
    if not isinstance(endpoint,str):
        return False
    match=re.fullmatch(r'repos/([^/]+/[^/]+)/actions/(?:runs/[1-9][0-9]*(?:/attempts/1/jobs\?per_page=100|/artifacts\?per_page=100)?|artifacts/[1-9][0-9]*/zip)',endpoint)
    return match is not None and ci_evidence.valid_repository(match.group(1))


def retrieve(endpoint, destination, limit, *, cwd):
    # Use fixed API host and validated path components, never a metadata URL.
    # Stream directly to a new private file; don't buffer archive bytes in RAM.
    ci_evidence.require(valid_endpoint(endpoint),'Invalid evidence API endpoint')
    ci_evidence.require(ci_evidence.positive(limit) and limit<=ci_evidence.MAX_ARCHIVE,
                        'Invalid download limit')
    with destination.open('xb') as stream:
        bounded_output([executable('gh'),'api','--hostname','github.com','--method','GET',endpoint],
                       stream,limit,cwd=cwd,timeout=90)
    ci_evidence.require(0 < destination.stat().st_size <= limit,
                        'Downloaded evidence size is outside contract')


def checkout_commit(source):
    try:
        result=subprocess.run([executable('git'),'rev-parse','--verify','HEAD'],cwd=source,  # nosec B603 B607 - absolute resolved CLI, constant argv, no shell
                              check=True,capture_output=True,text=True,timeout=15)
    except (OSError,subprocess.SubprocessError) as exc:
        raise ValueError('Expected a readable Git checkout') from exc
    return result.stdout.strip()


def collect(source, destination, repository, commit, run_ids, *, fetch=retrieve):
    source=Path(source).resolve()
    destination=Path(destination).resolve()
    ci_evidence.require(isinstance(commit,str) and re.fullmatch(r'[0-9a-f]{40}',commit),
                        'Invalid expected commit')
    ci_evidence.require(ci_evidence.valid_repository(repository),
                        'Invalid expected repository')
    ci_evidence.require(set(run_ids)==set(ci_evidence.CONTRACT)
                        and all(ci_evidence.positive(i) for i in run_ids.values())
                        and len(set(run_ids.values()))==len(run_ids),'Invalid workflow run IDs')
    ci_evidence.require(destination!=source and source not in destination.parents,
                        'Evidence destination must be outside the source tree')
    ci_evidence.require(checkout_commit(source)==commit,'Checkout commit mismatch')
    release.verify(source)
    # Refuse reuse, including a previous incomplete evidence directory.
    destination.mkdir(mode=0o700,parents=False,exist_ok=False)
    incomplete=destination/'INCOMPLETE'
    incomplete.touch(mode=0o600,exist_ok=False)
    prefix=f'repos/{repository}/actions'
    metadata={}
    for key,run_id in run_ids.items():
        root=destination/key
        root.mkdir(mode=0o700)
        base=f'{prefix}/runs/{run_id}'
        for filename,suffix in [('run.json',''),('jobs.json','/attempts/1/jobs?per_page=100'),
                                ('artifacts.json','/artifacts?per_page=100')]:
            fetch(base+suffix,root/filename,ci_evidence.MAX_METADATA,cwd=source)
        run,_,artifacts=ci_evidence.workflow_metadata(root,key,repository,commit)
        ci_evidence.require(run['id']==run_id,'Returned workflow run ID mismatch')
        metadata[key]=artifacts
    # Validate every run before downloading any archive. Bound the aggregate
    # declared archive size as well as each actual transfer.
    ci_evidence.require(sum(row['size_in_bytes'] for artifacts in metadata.values()
                            for row in artifacts.values())<=MAX_TOTAL_ARCHIVES,
                        'Aggregate evidence archive budget exceeded')
    for key,artifacts in metadata.items():
        for row in artifacts.values():
            archive=destination/key/(str(row['id'])+'.zip')
            fetch(f"{prefix}/artifacts/{row['id']}/zip",archive,row['size_in_bytes'],cwd=source)
        ci_evidence.check_workflow(destination/key,key,repository,commit)
    ci_evidence.require(checkout_commit(source)==commit,'Checkout changed during retrieval')
    result=ci_evidence.evaluate(source,destination,repository,commit)
    with (destination/'assessment.json').open('x',encoding='utf-8') as stream:
        json.dump(result,stream,indent=2)
    incomplete.unlink()
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository',default='ManeeshNandan/DataManOne')
    parser.add_argument('--commit',required=True)
    parser.add_argument('--destination',required=True)
    for key in ci_evidence.CONTRACT:
        parser.add_argument('--'+key+'-run',type=int,required=True)
    args=parser.parse_args()
    try:
        collect(Path(__file__).resolve().parents[1],args.destination,args.repository,args.commit,
                {key:getattr(args,key+'_run') for key in ci_evidence.CONTRACT})
    except (ValueError,KeyError,TypeError,OSError,RuntimeError,zipfile.BadZipFile,subprocess.SubprocessError):
        print('Evidence collection rejected or incomplete; check exact checkout, gh authentication, run IDs and report contracts.')
        return 1
    print('Original evidence collected and checked; no production approval.')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
