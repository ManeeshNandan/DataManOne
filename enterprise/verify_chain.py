"""Verify a complete explicitly ordered archive chain against an independent head."""
from .archive import verify

def verify_chain(bundles,key,scope,expected_head,initial=''):
    if not expected_head:raise ValueError('Independent trusted head required')
    previous=initial;seen=set();events=set();count=0
    for bundle in bundles:
        digest=verify(bundle,key,expected_previous=previous,expected_scope=str(scope))
        if digest in seen:raise ValueError('Repeated archive')
        seen.add(digest)
        for event in bundle['body']['records']:
            identity=event.get('event_id') or event.get('id')
            if not identity:raise ValueError('Missing event identity')
            if str(identity) in events:raise ValueError('Duplicate archive event')
            events.add(str(identity));count+=1
        previous=digest
    if previous!=expected_head:raise ValueError('Missing archive or wrong trusted head')
    return {'bundles':len(seen),'events':count,'head':previous}

if __name__=='__main__':
    import argparse,json
    from pathlib import Path
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    p=argparse.ArgumentParser();p.add_argument('--key',required=True);p.add_argument('--scope',required=True);p.add_argument('--head',required=True);p.add_argument('bundles',nargs='+');a=p.parse_args()
    print(verify_chain((json.loads(Path(f).read_text()) for f in a.bundles),load_pem_public_key(Path(a.key).read_bytes()),a.scope,a.head))
