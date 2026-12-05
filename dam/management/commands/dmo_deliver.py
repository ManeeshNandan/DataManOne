from django.core.management.base import BaseCommand
from enterprise.dispatch import drain
class Command(BaseCommand):
    help='Deliver durable pending event copies to configured external destinations.'
    def add_arguments(self,p):p.add_argument('--limit',type=int,default=100)
    def handle(self,*a,**o):self.stdout.write(f'Attempted {drain(min(1000,max(1,o["limit"])))} deliveries')
