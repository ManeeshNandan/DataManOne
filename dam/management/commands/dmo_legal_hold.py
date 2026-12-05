from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from dam.models import Organisation, ArchiveReceipt
from dam.services import audit

class Command(BaseCommand):
    help='Set local legal hold and propagate ON to existing immutable archive versions. Never releases holds.'
    def add_arguments(self,p):
        p.add_argument('--org',required=True,type=int);p.add_argument('--after',type=int,default=0);p.add_argument('--limit',type=int,default=100)
    def handle(self,*args,**o):
        if not 1<=o['limit']<=1000 or o['after']<0:
            raise CommandError('Invalid batch bounds')
        # Commit the local hold even if the storage service is unavailable.
        with transaction.atomic():
            org=Organisation.objects.select_for_update().get(pk=o['org'])
            if not org.legal_hold:
                org.legal_hold=True;org.save(update_fields=['legal_hold']);audit(org,'hold_service','legal_hold_enabled')
        from operations.distributed_retention import storage
        from enterprise.hold import hold_version
        try:
            client,bucket,_=storage()
        except Exception as exc:
            raise CommandError('Local hold active; remote setup failed: '+type(exc).__name__) from exc
        last=o['after'];count=0
        for receipt in ArchiveReceipt.objects.filter(organisation=org,pk__gt=last).order_by('pk')[:o['limit']]:
            try:
                # The remote object may be past its original retention; apply hold even then.
                hold_version(client,bucket,org.pk,receipt.object_key,receipt.object_version,receipt.digest)
                audit(org,'hold_service','archive_hold_confirmed',receipt.digest)
            except Exception as exc:
                raise CommandError(f'Local hold active; remote hold not confirmed. Retry --after {last}: '+type(exc).__name__) from exc
            last=receipt.pk;count+=1
        more=ArchiveReceipt.objects.filter(organisation=org,pk__gt=last).exists()
        self.stdout.write(f'Local hold ON; confirmed {count} versions; next_after={last}; more={str(more).lower()}')
