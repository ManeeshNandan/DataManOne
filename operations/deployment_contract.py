"""Narrow static release-version consistency check for shipped deployment templates.

Not a YAML parser, Kubernetes admission check, Helm rendering or image attestation.
"""
import argparse
import json
from pathlib import Path
from operations import release


def check(root, version):
    expected = {
        'README.md': (('# DataManOne v', '# DataManOne v'+version),),
        'deploy/helm/datamanone/Chart.yaml': (('version:', 'version: '+version),
                                               ('appVersion:', 'appVersion: "'+version+'"')),
        'deploy/helm/datamanone/values.yaml': (('image:', 'image: datamanone:'+version),),
        'deploy/kubernetes/web.yaml': (('image:', 'image: datamanone:'+version),),
    }
    failures = []
    for name, requirements in expected.items():
        try:
            lines = [line.strip() for line in (Path(root)/name).read_text(encoding='utf-8').splitlines()]
        except (OSError, UnicodeError):
            failures.append(name)
            continue
        for prefix, value in requirements:
            matches = [line for line in lines if line.startswith(prefix)]
            if matches != [value]:
                failures.append(name+': '+prefix)
    return {'gate':'deployment_version_consistency', 'status':'failed' if failures else 'passed',
            'failures':failures, 'scope':'Shipped template version fields only; no cluster validation'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.')
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    report = check(args.root, release.VERSION)
    with Path(args.out).open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
    return int(report['status']!='passed')


if __name__=='__main__':
    raise SystemExit(main())
