"""Read-only same-schema code-switch qualification; never modifies live services."""
import argparse
import json
import re
from pathlib import Path
from operations import release


def verified_manifest(root):
    root = Path(root)
    path = root / release.MANIFEST
    if path.is_symlink() or not path.is_file():
        raise ValueError('Invalid source manifest')
    raw = path.read_bytes()
    manifest = json.loads(raw)
    if (set(manifest) != {'format', 'product', 'version', 'files'} or
            manifest['format'] != 1 or manifest['product'] != 'DataManOne' or
            not re.fullmatch(r'1\.0\.0-rc\.[1-9][0-9]*', manifest['version'])):
        raise ValueError('Invalid release metadata')
    actual = {name: {'sha256': release.digest(file), 'bytes': file.stat().st_size}
              for name, file in release.source_files(root)}
    if raw != release.canonical({**manifest, 'files': actual}):
        raise ValueError('Source manifest mismatch')
    return manifest


def compatibility(previous, candidate):
    old, new = verified_manifest(previous), verified_manifest(candidate)
    if old['version'] == new['version']:
        raise ValueError('Distinct release versions required')
    def contract(path):
        return (path.startswith(('dam/migrations/', 'config/', 'deploy/', 'locks/')) or
                path.startswith('requirements') or path in ('dam/models.py', 'static/app.css'))
    # Image tags alone do not affect the native deployment contract.
    def native_contract(path):
        return contract(path) and not path.startswith(('deploy/helm/', 'deploy/kubernetes/'))
    changed = sorted(p for p in set(old['files']) | set(new['files'])
                     if native_contract(p) and old['files'].get(p) != new['files'].get(p))
    return {'previous': old['version'], 'candidate': new['version'],
            'changed_contract_files': changed, 'same_schema_code_switch_candidate': not changed,
            'publisher_authenticated': False, 'production_approved': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous', required=True)
    parser.add_argument('--candidate', required=True)
    args = parser.parse_args()
    result = compatibility(args.previous, args.candidate)
    print(json.dumps(result, indent=2))
    return 0 if result['same_schema_code_switch_candidate'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
