"""Non-destructive retention inventory for all organisations or a selected one."""
import json
from datetime import timedelta
from django.core.management.base import BaseCommand
from django.utils import timezone
from dam.models import Organisation, Event, Delivery, Alert

class Command(BaseCommand):
    help = 'Read-only retention inventory. External retention remains operator-managed.'
    def add_arguments(self, parser):
        parser.add_argument('--org', type=int)
    def handle(self, *args, **options):
        now = timezone.now()
        orgs = Organisation.objects.all()
        if options['org'] is not None: orgs = orgs.filter(pk=options['org'])
        for org in orgs.iterator():
            expired = Event.objects.filter(asset__organisation=org, occurred_at__lt=now-timedelta(days=org.retention_days))
            protected = expired.filter(archivemembership__receipt__organisation=org, archivemembership__receipt__retain_until__gt=now)
            external = expired.filter(pk__in=Delivery.objects.values('event_id'))
            evidence = expired.filter(pk__in=Alert.objects.exclude(event__isnull=True).values('event_id'))
            pending = external.filter(pk__in=Delivery.objects.filter(delivered_at__isnull=True).values('event_id'))
            self.stdout.write(json.dumps({'organisation':org.pk,'legal_hold':org.legal_hold,'expired':expired.count(),'receipt_protected':protected.count(),'external_delivery_history':external.count(),'pending_external_deliveries':pending.count(),'alert_linked_events':evidence.count(),'candidate_local_only':0 if org.legal_hold else protected.exclude(pk__in=Delivery.objects.values('event_id')).exclude(pk__in=Alert.objects.exclude(event__isnull=True).values('event_id')).count(),'candidate_reconciliation':0 if org.legal_hold else protected.filter(pk__in=external.values('pk')).exclude(pk__in=pending.values('pk')).exclude(pk__in=evidence.values('pk')).count(),'remote_verification_required':True}))
