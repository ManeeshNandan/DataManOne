"""Agent certificate binding and signed staged updates (no auto-execution)."""
import hashlib,hmac,json,os,re,shutil,tempfile
from pathlib import Path
from urllib.parse import unquote
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def cert_fingerprint(escaped_pem):
    if not isinstance(escaped_pem,str) or not 1<=len(escaped_pem)<=20000:raise ValueError('Invalid certificate')
    pem=unquote(escaped_pem).encode('ascii');return x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex()

def bound(agent_id,escaped_pem,mapping):
    expected=mapping.get(str(agent_id),[])
    if not isinstance(expected,list) or not expected:return False
    try:actual=cert_fingerprint(escaped_pem)
    except (ValueError,UnicodeError):return False
    return any(isinstance(x,str) and hmac.compare_digest(actual,x.lower()) for x in expected)

def version(v):
    if not isinstance(v,str) or not re.fullmatch(r'\d{1,6}\.\d{1,6}\.\d{1,6}',v):raise ValueError('Invalid version')
    return tuple(map(int,v.split('.')))

def stage(package,manifest,signature,key,current,dest):
    import base64
    package=Path(package);dest=Path(dest)
    with Path(manifest).open("rb") as f: raw=f.read(16385)
    if len(raw)>16384:raise ValueError('Manifest too large')
    public=serialization.load_pem_public_key(Path(key).read_bytes())
    if not isinstance(public,Ed25519PublicKey):raise ValueError('Ed25519 release key required')
    with Path(signature).open("rb") as f: encoded=f.read(1025)
    if len(encoded)>1024:raise ValueError("Signature too large")
    public.verify(base64.b64decode(encoded.strip(),validate=True),raw)
    from engine.strict_json import decode
    meta=decode(raw,max_bytes=16384)
    if not isinstance(meta,dict):raise ValueError("Invalid manifest")
    if set(meta)!={'version','sha256','size','filename'} or version(meta['version'])<=version(current):raise ValueError('Downgrade or invalid manifest')
    if not isinstance(meta['sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',meta['sha256']) or meta['filename']!=f"datamanone-agent-{meta['version']}.zip" or type(meta['size']) is not int or not 1<=meta['size']<=256*1024*1024:raise ValueError('Invalid package metadata')
    dest.mkdir(mode=0o700,parents=True,exist_ok=True);target=dest/meta['filename'];digest=hashlib.sha256();total=0
    with tempfile.NamedTemporaryFile(dir=dest,delete=False) as out:
        tmp=Path(out.name)
        try:
            with package.open('rb') as source:
                for block in iter(lambda:source.read(1024*1024),b''):
                    total+=len(block)
                    if total>meta['size']:raise ValueError('Package length mismatch')
                    digest.update(block);out.write(block)
            if total!=meta['size'] or not hmac.compare_digest(digest.hexdigest(),meta['sha256']):raise ValueError('Package hash mismatch')
            out.flush();os.fsync(out.fileno());out.close();os.link(tmp,target)
        finally:tmp.unlink(missing_ok=True)
    return target

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--manifest',required=True);p.add_argument('--signature',required=True);p.add_argument('--public-key',required=True);p.add_argument('--current-version',required=True);p.add_argument('--stage-dir',required=True);a=p.parse_args()
    print(stage(a.package,a.manifest,a.signature,a.public_key,a.current_version,a.stage_dir))
