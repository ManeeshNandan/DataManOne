"""Verify a complete explicitly ordered archive chain against an independent head."""
from .archive import verify, load_archive, HEX
from .retention import identity

def verify_chain(bundles,key,scope,expected_head,initial=''):
    if not isinstance(expected_head,str) or not HEX.fullmatch(expected_head) or not isinstance(initial,str) or (initial and not HEX.fullmatch(initial)):raise ValueError('Independent trusted head required')
    previous=initial;seen=set();events=set();members=set();count=0
    for bundle in bundles:
        digest=verify(bundle,key,expected_previous=previous,expected_scope=str(scope))
        if digest in seen:raise ValueError('Repeated archive')
        seen.add(digest)
        for event in bundle['body']['records']:
            event_id=event.get('event_id') or event.get('id')
            if type(event_id) not in (int,str) or not event_id:raise ValueError('Missing event identity')
            if str(event_id) in events:raise ValueError('Duplicate archive event')
            events.add(str(event_id));count+=1
            if 'asset_id' in event or 'source_id' in event:
                # Older offline exports use the numeric local asset PK.
                asset=event.get('asset_id')
                member=identity({**event,'asset_id':str(asset)}) if type(asset) is int and asset>0 else identity(event)
                if member in members:raise ValueError('Repeated archived source identity')
                members.add(member)
        previous=digest
    if not seen or previous!=expected_head:raise ValueError('Missing archive or wrong trusted head')
    return {'bundles':len(seen),'events':count,'head':previous}

if __name__=='__main__':
    import argparse,json
    from pathlib import Path
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    p=argparse.ArgumentParser();p.add_argument('--key',required=True);p.add_argument('--scope',required=True);p.add_argument('--head',required=True);p.add_argument('bundles',nargs='+');a=p.parse_args()
    print(verify_chain((load_archive(f) for f in a.bundles),load_pem_public_key(Path(a.key).read_bytes()),a.scope,a.head))
