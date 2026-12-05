"""Provision an initial authenticator secret through an operator-only channel."""
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from dam.models import UserMFA
from dam.services import audit
from governance.auth import fernet
from governance.mfa_provisioning import new_secret, pending_token, enrollment_token, write_private
import os


class Command(BaseCommand):
    help = 'Create an initial MFA secret in a new private file. Verify user identity out of band first.'

    def add_arguments(self, parser):
        parser.add_argument('--username', required=True)
        parser.add_argument('--out', required=True)
        parser.add_argument('--confirm-identity', action='store_true')

    def handle(self, *args, **opts):
        if not opts['confirm_identity'] or os.getenv('DMO_LOCAL_MFA') != '1':
            raise CommandError('Local MFA and explicit out-of-band identity confirmation required')
        target = None
        try:
            with transaction.atomic():
                user = get_user_model().objects.select_for_update().get(username=opts['username'], is_active=True)
                row = UserMFA.objects.select_for_update().filter(user=user).first()
                if row and (row.enabled or enrollment_token(row.encrypted_secret, False)):
                    raise CommandError('Already enrolled or provisioned; no automatic reset')
                secret = new_secret()
                token = pending_token(fernet(), secret)
                target = write_private(opts['out'], secret)
                UserMFA.objects.update_or_create(user=user, defaults={'encrypted_secret':token,'enabled':False,'last_counter':-1,'recovery_hashes':[]})
                audit(None, None, 'mfa_provisioned', str(user.pk))
        except Exception as exc:
            if target is not None:
                target.unlink(missing_ok=True)
            if isinstance(exc, CommandError):
                raise
            raise CommandError('MFA provisioning failed; verify user, private output directory and database configuration') from None
        self.stdout.write('Provisioned. Transfer the private file through a verified out-of-band channel, then securely dispose of it. Secret not printed.')
