from django.core.management.base import BaseCommand
from django.utils import timezone
from dam.models import Notification, Organisation, Event, Delivery, RateBucket, AccessReview
import time, os
from dam.services import audit

class Command(BaseCommand):
    help='Send pending alert emails and enforce configured retention. Run one instance at a time.'
    def add_arguments(self,p): p.add_argument('--purge',action='store_true',help='Enable destructive event retention; legal hold is respected.'); p.add_argument('--notify',action='store_true')
    def handle(self,*args,**options):
        from django.db import connection
        from operations.locks import maintenance_lock
        with maintenance_lock(connection) as acquired:
            if not acquired:
                self.stdout.write('Maintenance already running'); return
            self.run_maintenance(options)
    def run_maintenance(self, options):
        now=timezone.now()
        if options['notify']:
            from dam.notifications import drain_notifications
            from django.core.management.base import CommandError
            try:
                report = drain_notifications()
            except ValueError as exc:
                raise CommandError('Notification transport rejected') from exc
            self.stdout.write(f"Notifications: sent={report['sent']} retrying={report['retrying']} deferred={report['deferred']}")
        from dam.models import IdentityChallenge
        IdentityChallenge.objects.filter(expires_at__lte=now).delete()
        RateBucket.objects.filter(window__lt=int(time.time())//300-288).delete()
        AccessReview.objects.filter(state__in=['pending','approved'],expires_at__lte=now).update(state='expired')
        if options['purge']:
            from operations.retention_service import purge_verified
            from django.core.management.base import CommandError
            try:
                purge_verified(self.stdout.write, self.stderr.write)
            except Exception as exc:
                raise CommandError('Retention disabled: '+type(exc).__name__) from exc
