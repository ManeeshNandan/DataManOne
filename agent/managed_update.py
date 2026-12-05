"""Install an operator-delivered signed package, check service, roll back on failure."""
import argparse
from pathlib import Path
from agent.release_install import install
from agent.trust import version
from agent.lifecycle import locked, private_dir, pointer_value, local_command, activate, recover, read_json, atomic_json


def apply(root, package, manifest, signature, key, restart, health):
    with locked(root) as root:
        private_dir(root/'releases')
        recover(root, 'releases', restart, health)
        current = pointer_value(root, 'releases')
        watermark = root / 'release-watermark.json'
        highest = read_json(watermark)['version'] if watermark.exists() else current
        if version(highest) < version(current): highest = current
        # Validate against historical high-water mark, not just rolled-back version.
        # install compares its current argument to the actual current pointer; precheck
        # the signed manifest version again before staging, then verify staged name.
        candidate = read_json(manifest)['version']
        if version(candidate) <= version(highest): raise ValueError('Release replay or downgrade')
        target = install(root, package, manifest, signature, key, current, activate=False)
        if version(target.name) <= version(highest): raise ValueError('Release replay or downgrade')
        atomic_json(watermark, {'version':target.name})
        activate(root, 'releases', target.name, restart, health)
        return target.name


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True);p.add_argument('--config',required=True)
    sub=p.add_subparsers(dest='cmd',required=True);a=sub.add_parser('apply')
    for arg in ('package','manifest','signature','public-key'):a.add_argument('--'+arg,required=True)
    sub.add_parser('recover');args=p.parse_args();config=read_json(args.config)
    if set(config)!={'restart','health','timeout'}:raise ValueError('Invalid local service configuration')
    restart=lambda:local_command(config['restart'],config['timeout']);health=lambda:local_command(config['health'],config['timeout'])
    if args.cmd=='apply':print(apply(args.root,args.package,args.manifest,args.signature,args.public_key,restart,health))
    else:
        with locked(args.root) as root:print('Recovered' if recover(root,'releases',restart,health) else 'No interrupted activation')
if __name__=='__main__':main()
