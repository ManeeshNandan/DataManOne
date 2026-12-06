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
    raw = release.manifest_bytes(root)
    manifest = json.loads(raw)
    if (set(manifest) != {'format', 'product', 'version', 'files'} or
            manifest['format'] != 1 or manifest['product'] != 'DataManOne' or
            not re.fullmatch(r'1\.0\.0(?:-rc\.[1-9][0-9]*)?', manifest['version'])):
        raise ValueError('Invalid release metadata')
    actual = {name: {'sha256': release.digest(file), 'bytes': file.stat().st_size}
              for name, file in release.source_files(root)}
    if raw != release.canonical({**manifest, 'files': actual}):
        raise ValueError('Source manifest mismatch')
    return manifest


# Narrow, version-specific review of the RC44 production preflight transition.
# No generic exception for config/settings.py or arbitrary user-supplied hashes.
REVIEWED_SETTINGS = {
    'config/settings.py': ('8c727a036f2aecd090c7095e950de5b99623eaa8a2768a0fddecacff4bb4fc93',
                           '2059b59633ee3cd10c14f5be301e1ec67b4bc2b7495be40e137b2f32375ecd24'),
    'operations/preflight.py': ('cff52dcbcf38ceb2848a50d3438ea788cb193c5182e175ea6f6653db57d5f112',
                                'b0e7026f5641ddba78f6d80e0776785165cb9f8a80994d3ced42ac35f7c4aca0'),
}


def reviewed_settings_transition(old, new, changed):
    return (old['version']=='1.0.0-rc.43' and new['version'] in ('1.0.0-rc.46','1.0.0-rc.47')
            and changed==['config/settings.py']
            and all(old['files'].get(path,{}).get('sha256')==before
                    and new['files'].get(path,{}).get('sha256')==after
                    for path,(before,after) in REVIEWED_SETTINGS.items()))


def compatibility(previous, candidate, allow_reviewed_settings=False):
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
    reviewed = allow_reviewed_settings is True and reviewed_settings_transition(old,new,changed)
    return {'previous': old['version'], 'candidate': new['version'],
            'changed_contract_files': changed, 'reviewed_settings_transition': reviewed,
            'same_schema_code_switch_candidate': not changed or reviewed,
            'publisher_authenticated': False, 'production_approved': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous', required=True)
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--reviewed-settings-transition',action='store_true',
                        help='Permit only the fixed RC43 to RC46/RC47 reviewed settings/preflight hashes')
    args = parser.parse_args()
    result = compatibility(args.previous, args.candidate, args.reviewed_settings_transition)
    print(json.dumps(result, indent=2))
    return 0 if result['same_schema_code_switch_candidate'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
