"""Collect original GitHub Actions evidence for a verified exact checkout.

Requires the independently authenticated GitHub CLI (gh). Read-only API calls.
No automatic branch promotion, signature or production approval.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

from operations import ci_evidence, release


def retrieve(endpoint, destination, limit, *, cwd):
    # Use fixed API host and validated path components, never a metadata URL.
    # Stream directly to a new private file; don't buffer archive bytes in RAM.
    with destination.open('xb') as stream:
        subprocess.run(['gh','api','--hostname','github.com','--method','GET',endpoint],
                       cwd=cwd, stdout=stream, stderr=subprocess.DEVNULL,
                       check=True, timeout=90)
    ci_evidence.require(0 < destination.stat().st_size <= limit,
                        'Downloaded evidence size is outside contract')


def checkout_commit(source):
    result=subprocess.run(['git','rev-parse','--verify','HEAD'],cwd=source,
                          check=True,capture_output=True,text=True,timeout=15)
    return result.stdout.strip()


def collect(source, destination, repository, commit, run_ids, *, fetch=retrieve):
    source=Path(source).resolve()
    destination=Path(destination).resolve()
    ci_evidence.require(isinstance(commit,str) and re.fullmatch(r'[0-9a-f]{40}',commit),
                        'Invalid expected commit')
    ci_evidence.require(isinstance(repository,str) and re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository),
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
    # Validate every run before downloading any archive.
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
