"""Run reproducible development gates in an isolated temporary SQLite lab."""
import argparse
import json
import os
from pathlib import Path
import subprocess  # nosec B404 - local operator or fixed validation commands only
import sys
import tempfile
import time

STEPS = (
    ('standalone', ['-m', 'unittest', 'discover', '-s', 'tests', '-v']),
    ('django_dependency', ['-c', 'import django; print(django.get_version())']),
    ('django_check', ['manage.py', 'check']),
    ('migration_drift', ['manage.py', 'makemigrations', '--check', '--dry-run']),
    ('migrate', ['manage.py', 'migrate', '--noinput']),
    ('django_tests', ['manage.py', 'test', 'dam', '--noinput']),
    ('collectstatic', ['manage.py', 'collectstatic', '--noinput']),
)


def lab_environment(env, directory):
    # Allow only process/OS settings; do not inherit cloud, database, proxy or SSH credentials.
    allowed = {'PATH', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ'}
    result = {k: v for k, v in env.items() if k.upper() in allowed}
    directory = str(directory)
    result.update(DMO_DEBUG='1', DMO_VALIDATION_DIR=directory,
                  DJANGO_SETTINGS_MODULE='config.release_test_settings',
                  PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1',
                  HOME=directory, USERPROFILE=directory, APPDATA=directory,
                  LOCALAPPDATA=directory, TMPDIR=directory, TEMP=directory, TMP=directory,
                  AWS_EC2_METADATA_DISABLED='true')
    return result


def run(root, timeout=300):
    outcomes = []
    with tempfile.TemporaryDirectory(prefix='dmo-release-lab-') as directory:
        env = lab_environment(os.environ, directory)
        for name, args in STEPS:
            start = time.monotonic()
            try:
                result = subprocess.run([sys.executable, *args], cwd=root, env=env, timeout=timeout, check=False)  # nosec B603 - reviewed local argv, no shell
                status = 'passed' if result.returncode == 0 else ('blocked' if name == 'django_dependency' else 'failed')
                detail = {'returncode': result.returncode}
                if status == 'blocked':
                    detail['reason'] = 'Django import failed in isolated interpreter; install requirements in a virtual environment.'
            except subprocess.TimeoutExpired:
                status = 'timeout'
                detail = {'reason': 'Gate exceeded timeout'}
            except OSError:
                status = 'blocked'
                detail = {'reason': 'Interpreter could not be started'}
            outcomes.append({'gate': name, 'status': status, 'seconds': round(time.monotonic()-start, 3), **detail})
            if status != 'passed':
                # Independent tests may continue, but do not migrate after a failed schema check.
                if name != 'standalone':
                    break
        completed = {row['gate'] for row in outcomes}
        outcomes.extend({'gate': name, 'status': 'not_run'} for name, _ in STEPS if name not in completed)
    return {'scope': 'isolated SQLite development lab only', 'gates': outcomes,
            'development_gates_passed': all(row['status'] == 'passed' for row in outcomes),
            'production_approved': False,
            'unverified_external_gates': ['live PostgreSQL and collectors', 'proxy interoperability', 'cloud services', 'HA and recovery', 'performance', 'independent VAPT']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--timeout', type=int, default=300)
    args = parser.parse_args()
    if not 10 <= args.timeout <= 1800:
        parser.error('Timeout must be 10–1800 seconds')
    target = Path(args.out)
    with target.open('x', encoding='utf-8') as stream:
        result = run(Path(__file__).resolve().parents[1], args.timeout)
        json.dump(result, stream, indent=2)
    return 0 if result['development_gates_passed'] else 1

if __name__ == '__main__':
    sys.exit(main())
