"""Verify the exact installed native base package inventory; no package installation."""
import argparse
import importlib.metadata as metadata
import json
from pathlib import Path
import re


def normalized(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def read_lock(path):
    expected = {}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9_.-]*)==([0-9][A-Za-z0-9.+!-]*)', line)
        if not match or normalized(match[1]) in expected:
            raise ValueError('Invalid or duplicate locked package')
        expected[normalized(match[1])] = match[2]
    if not expected:
        raise ValueError('Empty package lock')
    return expected


def compare(expected, installed):
    actual = {}
    for name, version in installed:
        key = normalized(name)
        if key in actual:
            raise ValueError('Duplicate installed distribution')
        actual[key] = version
    missing = sorted(set(expected) - set(actual))
    unexpected = sorted(set(actual) - set(expected) - {'pip', 'setuptools', 'wheel'})
    mismatched = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
    return {'passed': not (missing or unexpected or mismatched), 'locked_packages': len(expected),
            'missing': missing, 'unexpected': unexpected, 'mismatched': mismatched,
            'scope': 'Base native package versions; bootstrap tools and OS packages not locked'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('lock')
    args = parser.parse_args()
    report = compare(read_lock(args.lock), ((d.metadata['Name'], d.version) for d in metadata.distributions()))
    print(json.dumps(report, sort_keys=True))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
