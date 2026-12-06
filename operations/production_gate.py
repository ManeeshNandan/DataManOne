"""Generate production release evidence, never grant production approval.

Run from a clean, trusted, fully provisioned validation virtual environment.
All local checks are rerun; historical reports are not accepted as evidence.
"""
import argparse
import json
import importlib.metadata as metadata
import os
from pathlib import Path
import subprocess  # nosec B404 - local operator or fixed validation commands only
import sys
from datetime import datetime, timezone
from operations import release, validate_release, security_review
from operations.deployment_contract import check as deployment_check

EXTERNAL_GATES = (
    'production_configuration_and_tls', 'deployed_dependency_and_os_audit',
    'postgresql_migrations_and_integration', 'live_connector_scope_and_audit_completeness',
    'tenant_isolation_and_identity_flows', 'gateway_interoperability_and_masking',
    'end_to_end_load_and_resource_limits', 'backup_restore_and_ha_rehearsal',
    'independent_vapt_and_remediation', 'operator_pilot_and_change_approval',
)


LOCAL_GATES = (
    'source_integrity', 'publisher_signature', 'deployment_version_consistency',
    'base_dependency_versions', 'installed_dependency_consistency', 'audit_format_fixtures',
    *(name for name, _ in validate_release.STEPS),
    'limited_ast_review', 'bandit', 'pip_audit', 'final_source_integrity',
)


def local_gate_summary(rows):
    """Require exactly one successful result for every expected local gate."""
    names = [row.get('gate') for row in rows]
    missing = sorted(set(LOCAL_GATES) - set(names))
    unexpected = sorted(set(names) - set(LOCAL_GATES))
    duplicate = sorted({name for name in names if names.count(name) > 1})
    failed = sorted({row['gate'] for row in rows if row.get('status') != 'passed'})
    return {'missing': missing, 'unexpected': unexpected, 'duplicate': duplicate,
            'failed': failed, 'passed': not (missing or unexpected or duplicate or failed)}


def command_gate(name, args, root, env, timeout):
    try:
        result = subprocess.run([sys.executable, *args], cwd=root, env=env,  # nosec B603 - reviewed local argv, no shell
                                timeout=timeout, check=False)
        return {'gate': name, 'status': 'passed' if result.returncode == 0 else 'failed',
                'returncode': result.returncode}
    except (OSError, subprocess.TimeoutExpired):
        return {'gate': name, 'status': 'blocked', 'reason': 'Process unavailable or timed out'}


def required_dependencies(root):
    """Validate direct base requirement versions; pip check alone misses absent packages."""
    try:
        from packaging.requirements import Requirement
        from packaging.version import Version
        missing, incompatible = [], []
        for line in (Path(root)/'requirements.txt').read_text(encoding='utf-8').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            req = Requirement(line)
            if req.marker and not req.marker.evaluate():
                continue
            try:
                version = Version(metadata.version(req.name))
            except metadata.PackageNotFoundError:
                missing.append(req.name)
                continue
            if not req.specifier.contains(version):
                incompatible.append(req.name)
        return {'gate':'base_dependency_versions', 'status':'failed' if missing or incompatible else 'passed',
                'missing':missing, 'incompatible':incompatible}
    except Exception:
        return {'gate':'base_dependency_versions','status':'blocked','reason':'Could not evaluate base requirements'}


def integrity_gate(root, public_key=None, *, expected_fingerprint=None):
    try:
        release.verify(root, public_key, expected_fingerprint=expected_fingerprint)
    except Exception:
        return {'gate': 'publisher_signature' if public_key else 'source_integrity',
                'status': 'failed', 'reason': 'Source or signature verification failed'}
    return {'gate': 'publisher_signature' if public_key else 'source_integrity', 'status': 'passed'}


def evaluate(root, out, public_key=None, online=False, timeout=300, *, expected_fingerprint=None):
    root, out = Path(root).resolve(), Path(out).resolve()
    if out == root or root in out.parents:
        raise ValueError('Evidence directory must be outside the release tree')
    if expected_fingerprint is not None and public_key is None:
        raise ValueError('Publisher fingerprint requires an independent public key')
    if public_key is not None:
        public_key = Path(public_key).resolve(strict=True)
        if root in public_key.parents:
            raise ValueError('Use an independently trusted public key outside the release tree')
    out.mkdir(mode=0o700, exist_ok=False)
    rows = [integrity_gate(root)]
    initial_digest = release.digest(root/release.MANIFEST) if rows[0]['status']=='passed' else None
    rows.append(integrity_gate(root, public_key, expected_fingerprint=expected_fingerprint) if public_key else
                {'gate': 'publisher_signature', 'status': 'blocked', 'reason': 'No independently trusted publisher key supplied'})
    if rows[0]['status'] == 'passed' and rows[1]['status'] != 'failed':
        env = validate_release.lab_environment(os.environ, out)
        rows.append(deployment_check(root, release.VERSION))
        rows.append(required_dependencies(root))
        rows.append(command_gate('installed_dependency_consistency', ['-m', 'pip', 'check'], root, env, timeout))
        rows.append(command_gate('audit_format_fixtures', ['-m', 'operations.compatibility'], root, env, timeout))
        dev = validate_release.run(root, timeout)
        (out/'development.json').write_text(json.dumps(dev, indent=2), encoding='utf-8')
        rows.extend(dev['gates'])
        try:
            sec = security_review.run(root, out/'security', timeout, online)
            rows.extend(x for x in sec['gates'] if x['gate'] != 'independent_vapt')
        except Exception:
            rows.append({'gate':'security_review','status':'blocked','reason':'Security evidence generation did not complete'})
        (out/'python-sbom.json').write_bytes(release.canonical(release.environment_sbom()))
    else:
        rows.append({'gate':'local_execution','status':'not_run','reason':'Integrity or supplied publisher signature failed'})
    final = integrity_gate(root, public_key, expected_fingerprint=expected_fingerprint)
    unchanged = (initial_digest is not None and final['status']=='passed'
                 and release.digest(root/release.MANIFEST)==initial_digest)
    rows.append({'gate':'final_source_integrity','status':'passed' if unchanged else 'failed'})
    local_summary = local_gate_summary(rows)
    local_passed = local_summary['passed']
    rows.extend({'gate': name, 'status': 'not_run', 'reason': 'Requires authorised environment-specific evidence'} for name in EXTERNAL_GATES)
    report = {'version': release.VERSION, 'created_utc': datetime.now(timezone.utc).isoformat(),
              'manifest_sha256': initial_digest,
              'publisher_fingerprint_pinned': expected_fingerprint is not None and local_summary['passed'],
              'local_gate_summary': local_summary,
              'local_gates_passed': local_passed, 'production_approved': False,
              'scope': 'Local evidence only; independent and environment-specific gates remain required',
              'gates': rows}
    (out/'production-gates.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', required=True)
    p.add_argument('--public-key', help='Independently trusted publisher Ed25519 public key')
    p.add_argument('--publisher-sha256', help='Independently obtained lowercase SHA-256 of Ed25519 SPKI DER')
    p.add_argument('--online', action='store_true', help='Enable dependency advisory requests')
    p.add_argument('--timeout', type=int, default=300)
    args = p.parse_args()
    if not 10 <= args.timeout <= 1800:
        p.error('Timeout must be 10–1800 seconds')
    report = evaluate(Path(__file__).resolve().parents[1], args.out, args.public_key, args.online, args.timeout, expected_fingerprint=args.publisher_sha256)
    print('Local evidence generated; production approval requires external evidence.')
    return 0 if report['local_gates_passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
