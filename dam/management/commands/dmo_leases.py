from django.core.management.base import BaseCommand,CommandError
class Command(BaseCommand):
    help='Reconcile approved PostgreSQL access leases using DBA-owned catalog; opt-in.'
    def handle(self,*args,**options):
        from governance.provision import run
        if run():raise CommandError('Some leases failed; investigate and retry immediately.')
