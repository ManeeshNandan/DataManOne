"""Disposable local STARTTLS notification rehearsal with no external mail delivery."""
import json
import os
import ssl
import sys
import uuid
from email import policy
from email.parser import BytesParser
from pathlib import Path


def run():
    if (os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted' or
            os.getenv('DJANGO_SETTINGS_MODULE') != 'config.release_test_settings' or os.getenv('DMO_DB_HOST')):
        raise RuntimeError('Disposable hosted SQLite lab required')
    root = Path(os.environ['DMO_VALIDATION_DIR']).resolve()
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from django.test import override_settings
    from django.utils import timezone
    from django.core.management import call_command
    from dam.models import Organisation, Asset, Agent, Notification, Policy
    from dam.services import ingest, issue_token
    from aiosmtpd.controller import Controller
    if connection.vendor != 'sqlite' or not settings.DEBUG or Path(settings.DATABASES['default']['NAME']).resolve() != root/'validation.sqlite3' or Organisation.objects.exists():
        raise RuntimeError('Fresh isolated database required')
    org = Organisation.objects.create(name='Synthetic SMTP lab', alert_email='lab@example.invalid')
    asset = Asset.objects.create(organisation=org, name='Lab source', engine='postgresql')
    _, digest = issue_token()
    agent = Agent.objects.create(asset=asset, name='Lab agent', token_hash=digest)
    Policy.objects.create(organisation=org, name='DMO_PRIVATE_MARKER', operation='SELECT', severity='high')
    def event():
        return {'source_id':str(uuid.uuid4()), 'occurred_at':timezone.now().isoformat(), 'operation':'SELECT', 'object_name':'DMO_PRIVATE_MARKER'}
    first = event()
    ingest(agent,[first]); ingest(agent,[first])
    n = Notification.objects.get()
    class Handler:
        def __init__(self): self.messages = []
        async def handle_DATA(self, server, session, envelope):
            if session.ssl is None:
                return '530 TLS required'
            self.messages.append((tuple(envelope.rcpt_tos), envelope.original_content))
            return '451 temporary lab failure' if len(self.messages)==1 else '250 accepted'
    handler = Handler()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root/'server.crt', root/'server.key')
    controller = Controller(handler, hostname='127.0.0.1', port=18025, tls_context=context, require_starttls=True)
    controller.start()
    try:
        with override_settings(DEBUG=False, EMAIL_BACKEND='django.core.mail.backends.smtp.EmailBackend', EMAIL_HOST='127.0.0.1', EMAIL_PORT=18025, EMAIL_USE_TLS=True, EMAIL_USE_SSL=False, EMAIL_HOST_USER='', EMAIL_HOST_PASSWORD='', DEFAULT_FROM_EMAIL='security@example.invalid'):
            call_command('maintenance', notify=True)
            n.refresh_from_db()
            if n.sent_at or n.attempts != 1 or n.next_attempt <= timezone.now() or len(handler.messages)!=1:
                raise RuntimeError('Expected temporary delivery failure and backoff')
            call_command('maintenance', notify=True)
            if len(handler.messages)!=1: raise RuntimeError('Retry occurred before due time')
            Notification.objects.filter(pk=n.pk).update(next_attempt=timezone.now())
            call_command('maintenance', notify=True)
            n.refresh_from_db()
            if not n.sent_at or n.attempts!=1 or len(handler.messages)!=2:
                raise RuntimeError('Retry was not accepted')
            parsed = [BytesParser(policy=policy.default).parsebytes(raw) for _, raw in handler.messages]
            if parsed[0]['Message-ID'] != parsed[1]['Message-ID'] or not parsed[0]['Message-ID']:
                raise RuntimeError('Message reference changed across retry')
            if any(recipients!=('lab@example.invalid',) or b'DMO_PRIVATE_MARKER' in raw for recipients,raw in handler.messages):
                raise RuntimeError('Notification recipient or privacy failure')
            call_command('maintenance', notify=True)
            if len(handler.messages)!=2: raise RuntimeError('Sent message replayed')
            ingest(agent,[event()])
            Organisation.objects.filter(pk=org.pk).update(alert_email='replacement@example.invalid')
            call_command('maintenance', notify=True)
            stale = Notification.objects.get(sent_at__isnull=True)
            if stale.attempts or stale.next_attempt<=timezone.now() or len(handler.messages)!=2:
                raise RuntimeError('Stale recipient not deferred')
            with override_settings(EMAIL_USE_TLS=False):
                from django.core.management.base import CommandError
                try: call_command('maintenance', notify=True)
                except CommandError: pass
                else: raise RuntimeError('Plaintext SMTP accepted')
    finally:
        controller.stop()
    return {'status':'passed','smtp_starttls':True,'temporary_rejection_retried':True,'stable_message_reference':True,'stale_recipient_deferred':True,'raw_marker_excluded':True,'plaintext_rejected':True,'production_approved':False,'scope':'Loopback STARTTLS SMTP acceptance; not end-user delivery or exactly-once mail'}


if __name__ == '__main__':
    result = run()
    with Path(sys.argv[1]).open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2)
    print('SMTP STARTTLS rejection, retry, recipient and privacy checks passed')
