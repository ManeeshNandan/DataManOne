import json
from django.core.management.base import BaseCommand, CommandError
from enterprise.retention_coordination import load_json,save_json

class Command(BaseCommand):
    help='Plan or reconcile local retention after externally verified disposition. Never deletes remote copies.'
    def add_arguments(self,p):
        sub=p.add_subparsers(dest='action',required=True)
        plan=sub.add_parser('plan');plan.add_argument('--org',type=int,required=True);plan.add_argument('--limit',type=int,default=100);plan.add_argument('--out',required=True)
        check=sub.add_parser('check');check.add_argument('--plan',required=True);check.add_argument('--approval',required=True);check.add_argument('--attestations',required=True)
        commit=sub.add_parser('commit');commit.add_argument('--plan',required=True);commit.add_argument('--approval',required=True);commit.add_argument('--attestations',required=True);commit.add_argument('--confirm-quiesced',action='store_true',required=True)
    def handle(self,*args,**o):
        from operations.distributed_retention import plan,reconcile
        try:
            if o['action']=='plan':
                data=plan(o['org'],o['limit']);save_json(o['out'],data)
                self.stdout.write(f"Planned {len(data['events'])} events; no changes made.")
            else:
                result=reconcile(load_json(o['plan']),load_json(o['approval']),load_json(o['attestations']),apply=o['action']=='commit')
                self.stdout.write(json.dumps(result))
        except Exception as exc:
            raise CommandError('Reconciliation blocked: '+type(exc).__name__) from exc
