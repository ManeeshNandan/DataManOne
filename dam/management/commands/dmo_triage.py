from django.core.management.base import BaseCommand
from django.db import transaction
from dam.models import Organisation,Alert,Incident,AddonSetting
from dam.services import audit
class Command(BaseCommand):
    help='Generate investigation cases from critical alerts for organisations opting into auto_triage.'
    def handle(self,*a,**o):
        for org in Organisation.objects.filter(addonsetting__key='auto_triage',addonsetting__enabled=True):
            with transaction.atomic():
                locked=Organisation.objects.select_for_update().get(pk=org.pk)
                alerts=Alert.objects.filter(asset__organisation=locked,severity='critical',state='open',incident__isnull=True).order_by('pk')[:100]
                for alert in alerts:
                    incident,created=Incident.objects.get_or_create(organisation=locked,alert=alert,defaults={'title':alert.title,'severity':alert.severity,'notes':'Auto-triaged. Requires analyst verification.'})
                    if created:audit(locked,'triage_service','auto_incident',incident.pk)
