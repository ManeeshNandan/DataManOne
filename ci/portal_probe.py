"""Synthetic authenticated portal qualification on the disposable native CI host."""
import argparse
import json
import os
import ssl
import sys
import time
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request
from governance.logic import totp
from operations.monitoring import NoRedirect

BASE = 'https://127.0.0.1'


class CSRFParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == 'input' and fields.get('name') == 'csrfmiddlewaretoken':
            self.token = fields.get('value')


def csrf(body):
    parser = CSRFParser()
    parser.feed(body.decode('utf-8'))
    if not parser.token or not parser.token.isascii() or not parser.token.isalnum() or len(parser.token) != 64:
        raise RuntimeError('Expected masked CSRF form token')
    return parser.token


class Portal:
    def __init__(self):
        self.jar = CookieJar()
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPCookieProcessor(self.jar),
                                   HTTPSHandler(context=ssl.create_default_context(cafile='/etc/ssl/certs/dmo-ci-root.pem')))

    def request(self, path, expected, form=None):
        parsed = urlsplit(path)
        if not path.startswith('/') or path.startswith('//') or parsed.netloc or parsed.scheme:
            raise ValueError('Only local portal paths permitted')
        headers = {'Referer': BASE + path}
        data = None if form is None else urlencode(form).encode('ascii')
        req = Request(BASE + path, data=data, headers=headers)
        try:
            response = self.opener.open(req, timeout=20)
        except HTTPError as exc:
            response = exc
        with response:
            if response.code != expected:
                raise RuntimeError(f'Unexpected portal status {response.code}, expected {expected}: {parsed.path}')
            body = response.read(2 * 1024 * 1024 + 1)
            if len(body) > 2 * 1024 * 1024 or 'no-store' not in response.headers.get('Cache-Control', ''):
                raise RuntimeError('Portal response size or cache policy invalid')
            return body, response.headers.get('Location', '')

    def form(self, path, fields, expected, source=None):
        body, _ = self.request(source or path, 200)
        return self.request(path, expected, {**fields, 'csrfmiddlewaretoken': csrf(body)})

    def login(self, actor):
        self.form('/accounts/login/', {'username': actor['username'], 'password': actor['password']}, 302)
        _, location = self.request('/', 302)
        if location != '/accounts/mfa/':
            raise RuntimeError('Password-only session not gated by MFA')
        session = next((cookie for cookie in self.jar if cookie.name == 'sessionid'), None)
        if not session or not session.secure or not session.has_nonstandard_attr('HttpOnly') or session.get_nonstandard_attr('SameSite') != 'Lax':
            raise RuntimeError('Missing session cookie protection')

    def enroll(self, actor):
        self.login(actor)
        old_session = next(c.value for c in self.jar if c.name == 'sessionid')
        body, _ = self.request('/accounts/mfa/', 200)
        if actor['secret'].encode() in body:
            raise RuntimeError('MFA enrollment secret exposed')
        code = totp(actor['secret'], int(time.time()) // 30)
        body, _ = self.request('/accounts/mfa/', 200, {'code': code, 'csrfmiddlewaretoken': csrf(body)})
        if b'Save these one-time recovery codes securely' not in body:
            raise RuntimeError('Initial MFA enrollment did not complete')
        self.request('/', 200)
        if old_session == next(c.value for c in self.jar if c.name == 'sessionid'):
            raise RuntimeError('MFA did not rotate the session key')
        return code


def seed():
    if os.environ.get('DMO_CI_LAB') != '1' or os.environ.get('DMO_DB_PORT') != '55431':
        raise RuntimeError('Disposable qualification database required')
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    import django
    django.setup()
    import secrets
    import uuid
    from django.contrib.auth import get_user_model
    from django.utils import timezone
    from dam.models import Organisation, Membership, Asset, Agent, Event, UserMFA
    from dam.services import issue_token
    from governance.auth import fernet
    from governance.mfa_provisioning import new_secret, pending_token
    result = {}
    for role, marker in [('admin', 'ci_private_alpha'), ('viewer', 'ci_private_beta'), ('unprovisioned', 'ci_private_gamma')]:
        org = Organisation.objects.create(name='Portal lab ' + role)
        password = secrets.token_urlsafe(32)
        username = 'ci_portal_' + role
        user = get_user_model().objects.create_user(username=username, password=password)
        Membership.objects.create(organisation=org, user=user, role='viewer' if role == 'unprovisioned' else role)
        asset = Asset.objects.create(organisation=org, name=marker, engine='postgresql')
        _, digest = issue_token()
        agent = Agent.objects.create(asset=asset, name=marker, token_hash=digest)
        Event.objects.create(asset=asset, agent=agent, source_id=uuid.uuid4(), occurred_at=timezone.now(), operation='SELECT', object_name=marker)
        actor = {'username': username, 'password': password, 'org': org.pk, 'asset': asset.pk, 'marker': marker}
        if role != 'unprovisioned':
            actor['secret'] = new_secret()
            UserMFA.objects.create(user=user, encrypted_secret=pending_token(fernet(), actor['secret']))
        result[role] = actor
    print(json.dumps(result))


def run(actors):
    admin, viewer, unprovisioned = (actors[k] for k in ('admin', 'viewer', 'unprovisioned'))
    a = Portal()
    code = a.enroll(admin)
    for path in ('/manage/assets/', '/report/activity/'):
        body, _ = a.request(path, 200)
        if admin['marker'].encode() not in body or viewer['marker'].encode() in body or unprovisioned['marker'].encode() in body:
            raise RuntimeError('Tenant marker isolation failed')
    a.request('/manage/assets/' + str(viewer['asset']) + '/', 404)
    a.form('/switch/', {'org': viewer['org']}, 404, source='/')
    a.request('/manage/assets/' + str(admin['asset']) + '/', 200)
    a.form('/accounts/logout/', {}, 302, source='/')
    a.login(admin)
    a.form('/accounts/mfa/', {'code': code}, 200)
    _, location = a.request('/', 302)
    if location != '/accounts/mfa/':
        raise RuntimeError('Replayed TOTP elevated the session')
    v = Portal()
    v.enroll(viewer)
    for path in ('/manage/activity/', '/report/activity/', '/manage/assets/new/', '/enterprise/export/activity/xlsx/'):
        v.request(path, 403)
    u = Portal()
    u.login(unprovisioned)
    u.request('/accounts/mfa/', 403)
    return {'status': 'passed', 'primary_auth_mfa_gate': True, 'enrollment_material_hidden': True,
            'secure_session_cookie': True, 'mfa_session_rotated': True, 'totp_replay_rejected': True, 'unprovisioned_denied': True,
            'tenant_list_and_csv_isolation': True, 'foreign_asset_denied': True,
            'foreign_org_switch_denied': True, 'viewer_restrictions': True}


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        # systemd-run does not inherit the runner environment; seed additionally checks the lab DB.
        if sys.argv[1:] != ['seed']:
            raise RuntimeError('Disposable hosted CI required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['seed', 'run'])
    parser.add_argument('actors', nargs='?')
    parser.add_argument('out', nargs='?')
    args = parser.parse_args()
    if args.command == 'seed':
        seed()
    else:
        result = run(json.loads(Path(args.actors).read_text()))
        with Path(args.out).open('x', encoding='utf-8') as stream:
            json.dump(result, stream, indent=2)
        print('Authenticated portal MFA and tenant isolation verified')


if __name__ == '__main__':
    main()
