"""Offline signing and bundling utilities for authorised retention custodians."""
import argparse
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from enterprise.retention_coordination import load_json, save_json, attest, approve, SINKS


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    for action in ('attest','approve'):
        p=sub.add_parser(action);p.add_argument('--plan',required=True);p.add_argument('--reference',required=True);p.add_argument('--key',required=True);p.add_argument('--out',required=True)
        p.add_argument('--encrypted',action='store_true')
        if action=='attest':
            p.add_argument('--sink',choices=sorted(SINKS),required=True)
            p.add_argument('--confirm-all-copies-removed-and-replay-fenced',action='store_true',required=True)
        else:
            p.add_argument('--attestations',required=True)
            p.add_argument('--confirm-policy-and-evidence-reviewed',action='store_true',required=True)
    p=sub.add_parser('bundle');p.add_argument('--attestation',action='append',required=True);p.add_argument('--out',required=True)
    args=parser.parse_args()
    if args.action=='bundle':
        result={}
        for path in args.attestation:
            envelope=load_json(path);sink=envelope['body']['sink']
            if sink not in SINKS or sink in result:raise ValueError('Invalid or duplicate sink')
            result[sink]=envelope
    else:
        import getpass
        key=load_pem_private_key(Path(args.key).read_bytes(),password=getpass.getpass('Key password: ').encode() if args.encrypted else None)
        plan=load_json(args.plan)
        result=attest(plan,args.sink,args.reference,key) if args.action=='attest' else approve(plan,args.reference,key,load_json(args.attestations))
    save_json(args.out,result)
    print('Evidence written; no deletion performed.')

if __name__=='__main__':main()
