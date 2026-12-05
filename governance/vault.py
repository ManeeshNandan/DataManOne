"""Local encrypted secret bundle, separate from portal and audit database.
No plaintext secret values in CLI arguments or output. Use a mature vault/KMS in production.
"""
import argparse,json,os,getpass, tempfile,re
from pathlib import Path
from cryptography.fernet import Fernet

def read_bundle(path,key):
    p=Path(path)
    if not p.exists():return {}
    data=json.loads(Fernet(key).decrypt(p.read_bytes()))
    if not isinstance(data,dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in data.items()):raise ValueError('Invalid bundle')
    return data

def write_bundle(path,key,values):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    encrypted=Fernet(key).encrypt(json.dumps(values,sort_keys=True).encode())
    fd,tmp=tempfile.mkstemp(prefix='.dmo-vault-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(encrypted);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def main():
    p=argparse.ArgumentParser();p.add_argument('file');p.add_argument('action',choices=['set','remove','list','rotate']);p.add_argument('name',nargs='?');a=p.parse_args();key=os.environ['DMO_VAULT_KEY'].encode();values=read_bundle(a.file,key)
    if a.action=='list':print('\n'.join(sorted(values)));return
    if a.action=='rotate':write_bundle(a.file,os.environ['DMO_VAULT_NEW_KEY'].encode(),values);print('Encrypted bundle rotated.');return
    if not a.name or not re.fullmatch(r'DMO_[A-Z0-9_]{1,100}',a.name):p.error('Use an explicit DMO_ environment variable name')
    if a.action=='set':values[a.name]=getpass.getpass('Secret: ')
    else:values.pop(a.name,None)
    write_bundle(a.file,key,values);print('Encrypted bundle updated.')
if __name__=='__main__':main()
