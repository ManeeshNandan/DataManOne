from django.core.management.base import BaseCommand
from operations.report_jobs import process_one,schedule_due,expire_reports

class Command(BaseCommand):
    help='Process scheduled and queued reports. Run periodically or via Celery.'
    def add_arguments(self,p): p.add_argument('--limit',type=int,default=3)
    def handle(self,*args,**options):
        if not 1<=options['limit']<=20: raise ValueError('Invalid job limit')
        scheduled=schedule_due();processed=0
        for _ in range(options['limit']):
            if not process_one():break
            processed+=1
        self.stdout.write(f'Scheduled {scheduled}; processed {processed}; expired {expire_reports()}')
