"""Bounded defensive HTTP assertions against the disposable native CI portal."""
import json
import os
import ssl
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request
from operations.monitoring import NoRedirect


def require_response(status, headers, expected):
    if status != expected:
        raise RuntimeError(f'Expected HTTP {expected}; received {status}')
    for name, value in [('X-Frame-Options', 'DENY'), ('X-Content-Type-Options', 'nosniff')]:
        if headers.get(name) != value:
            raise RuntimeError('Missing security response header: ' + name)
    if 'no-store' not in headers.get('Cache-Control', '') or 'max-age=' not in headers.get('Strict-Transport-Security', ''):
        raise RuntimeError('Missing no-store or HSTS policy')
    if "frame-ancestors 'none'" not in headers.get('Content-Security-Policy', ''):
        raise RuntimeError('Missing restrictive frame policy')


def run(token):
    opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile='/etc/ssl/certs/dmo-ci-root.pem')))
    def check(path, expected, body=None, headers=None):
        req = Request('https://127.0.0.1' + path, data=body, headers=headers or {})
        try:
            response = opener.open(req, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            require_response(response.code, response.headers, expected)
            return response.headers.get('Location', '')
    if not check('/', 302, headers={'X-DMO-Identity': 'synthetic-admin'}).startswith('/accounts/login/'):
        raise RuntimeError('Unauthenticated dashboard did not redirect to login')
    check('/health/metrics/', 403, headers={'Authorization': 'Bearer invalid-lab-token'})
    check('/accounts/login/', 403, b'username=synthetic', {'Content-Type': 'application/x-www-form-urlencoded'})
    path = '/api/v1/collector/heartbeat/'
    check(path, 401, b'{}', {'Content-Type': 'application/json'})
    check(path, 401, b'{}', {'Content-Type': 'application/json', 'Authorization': 'Bearer invalid-lab-token'})
    auth = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token}
    check(path, 400, b'{"x":0,"x":1}', auth)
    check(path, 400, b'{"x":NaN}', auth)
    check(path, 200, b'{}', auth)
    return {'http_security_checks': 8, 'status': 'passed', 'independent_vapt': False}


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise RuntimeError('Disposable hosted CI required')
    result = run(os.environ['DMO_AGENT_TOKEN'])
    with Path(sys.argv[1]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('Eight native HTTPS security assertions passed')


if __name__ == '__main__':
    main()
