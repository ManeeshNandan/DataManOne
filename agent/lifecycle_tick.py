"""Timer-driven local agent maintenance; no remote command or package download channel.
Use a separate trusted maintenance interpreter, not the candidate agent release.
"""
import argparse
from pathlib import Path
from cryptography import x509
from agent.lifecycle import locked, read_json, pointer_value, local_command, recover
from agent.renewal import prepare, install_approved, bounded
from agent.managed_update import apply
from agent.trust import version


def tick(config):
    if not isinstance(config,dict) or set(config)!={'lock_root','service','renewal','update'}:raise ValueError('Invalid maintenance configuration')
    service=config['service']
    if set(service)!={'restart','health','timeout'}:raise ValueError('Invalid service configuration')
    restart=lambda:local_command(service['restart'],service['timeout'])
    health=lambda:local_command(service['health'],service['timeout'])
    results=[]
    # Single maintenance lock serialises renewal and release updates on this host.
    with locked(config['lock_root']):
        r=config['renewal']
        if r is not None:
            if set(r)!={'root','agent','ca','renew_days','certificate'}:raise ValueError('Invalid renewal configuration')
            ca=x509.load_pem_x509_certificate(bounded(r['ca']))
            with locked(r['root']) as root:recover(root,'identities',restart,health)
            pending=prepare(r['root'],r['agent'],ca,renew_days=r['renew_days'])
            # If interrupted after activation but before pending cleanup, finish it.
            if pending is None and (Path(r['root'])/'pending'/'request.csr').exists():pending=Path(r['root'])/'pending'/'request.csr'
            if pending and Path(r['certificate']).is_file():
                install_approved(r['root'],r['agent'],ca,r['certificate'],restart,health);results.append('Certificate activated')
            elif pending:results.append('CSR awaiting approval')
            else:results.append('Certificate not due')
        u=config['update']
        if u is not None:
            if set(u)!={'root','package','manifest','signature','public_key'}:raise ValueError('Invalid update configuration')
            with locked(u['root']) as root:
                recover(root,'releases',restart,health)
                current=pointer_value(root,'releases');watermark=root/'release-watermark.json'
                highest=read_json(watermark)['version'] if watermark.exists() else current
                if version(current)>version(highest):highest=current
            if Path(u['manifest']).is_file() and version(read_json(u['manifest'])['version'])>version(highest):
                apply(u['root'],u['package'],u['manifest'],u['signature'],u['public_key'],restart,health);results.append('Signed release activated')
            else:results.append('No new release')
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',required=True);args=p.parse_args()
    for line in tick(read_json(args.config)):print(line)
if __name__=='__main__':main()
