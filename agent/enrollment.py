"""Signed CSR-specific enrollment authorizations for a separate trusted CA host.
No network endpoint, no CA private key on portal. A replay returns the same cert.
"""
import argparse,base64,hashlib,json,os,secrets,sqlite3,time
from pathlib import Path
from datetime import datetime,timezone
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from agent.certificates import issue,identity,write_new

FIELDS={'version','nonce','agent','csr_sha256','issued','expires','days'}

def canonical(data):return json.dumps(data,sort_keys=True,separators=(',',':')).encode()
def csr_hash(csr):return hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()

def authorize(key,agent,csr,ttl=900,days=30,now=None):
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('Ed25519 authorization key required')
    if not csr.is_signature_valid or csr.subject!=identity(agent):raise ValueError('CSR identity mismatch')
    if type(ttl) is not int or not 1<=ttl<=3600 or type(days) is not int or not 1<=days<=90:raise ValueError('Invalid lifetime')
    now=int(time.time()) if now is None else now
    data={'version':1,'nonce':secrets.token_hex(32),'agent':agent,'csr_sha256':csr_hash(csr),'issued':now,'expires':now+ttl,'days':days}
    return {'authorization':data,'signature':base64.b64encode(key.sign(canonical(data))).decode()}

def verify(public,ticket,agent,csr,now):
    if not isinstance(public,Ed25519PublicKey) or not isinstance(ticket,dict) or set(ticket)!={'authorization','signature'}:raise ValueError('Invalid ticket')
    data=ticket['authorization']
    if not isinstance(data,dict) or set(data)!=FIELDS:raise ValueError('Invalid authorization')
    public.verify(base64.b64decode(ticket['signature'],validate=True),canonical(data))
    import re
    if data['version']!=1 or not isinstance(data['nonce'],str) or not re.fullmatch('[0-9a-f]{64}',data['nonce']):raise ValueError('Invalid authorization identity')
    if any(type(data[k]) is not int for k in ('issued','expires','days')) or not 1<=data['expires']-data['issued']<=3600 or not 1<=data['days']<=90:raise ValueError('Invalid authorization lifetime')
    if not data['issued']<=now<data['expires']:raise ValueError('Authorization expired or not yet valid')
    if data['agent']!=agent or data['csr_sha256']!=csr_hash(csr) or csr.subject!=identity(agent) or not csr.is_signature_valid:raise ValueError('Authorization does not match CSR')
    return data

def enroll(ledger,public,ticket,agent,csr,ca,ca_key,now=None):
    now=int(time.time()) if now is None else now
    data=verify(public,ticket,agent,csr,now)
    ledger=Path(ledger)
    if not ledger.parent.is_dir() or ledger.is_symlink():raise ValueError('Use a private existing CA state directory')
    # Directory and file must be controlled by CA service account; never expose ledger to agents.
    if os.name=='posix' and ledger.parent.stat().st_mode&0o077:raise ValueError('CA state directory must be private (0700)')
    fd=os.open(ledger,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600);os.close(fd)
    if os.name=='posix' and ledger.stat().st_mode&0o077:raise ValueError('Ledger must be private (0600)')
    db=sqlite3.connect(ledger,timeout=10,isolation_level=None)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS enrollment(nonce TEXT PRIMARY KEY, digest TEXT NOT NULL, certificate BLOB NOT NULL)')
        db.execute('BEGIN IMMEDIATE')
        digest=hashlib.sha256(canonical(data)+ca.public_bytes(serialization.Encoding.DER)).hexdigest()
        row=db.execute('SELECT digest,certificate FROM enrollment WHERE nonce=?',(data['nonce'],)).fetchone()
        if row:
            if row[0]!=digest:raise ValueError('Authorization replay mismatch')
            pem=row[1]
        else:
            cert=issue(ca,ca_key,csr,agent,data['days'],now=datetime.fromtimestamp(now,timezone.utc));pem=cert.public_bytes(serialization.Encoding.PEM)
            db.execute('INSERT INTO enrollment VALUES(?,?,?)',(data['nonce'],digest,pem))
        db.commit();return pem
    except BaseException:
        db.rollback();raise
    finally:db.close()

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    a=sub.add_parser('authorize');a.add_argument('--signing-key',required=True);a.add_argument('--ttl',type=int,default=900);a.add_argument('--days',type=int,default=30)
    b=sub.add_parser('enroll')
    for k in ('authorization-key','ticket','ledger','ca-cert','ca-key'):b.add_argument('--'+k,required=True)
    for c in (a,b):
        for k in ('agent','csr','out'):c.add_argument('--'+k,required=True)
    args=p.parse_args();csr=x509.load_pem_x509_csr(Path(args.csr).read_bytes())
    import getpass
    def private(path):
        pw=getpass.getpass('Private key passphrase (empty if unencrypted): ')
        return serialization.load_pem_private_key(Path(path).read_bytes(),password=pw.encode() if pw else None)
    if args.cmd=='authorize':out=canonical(authorize(private(args.signing_key),args.agent,csr,args.ttl,args.days))
    else:
        path=Path(args.ticket)
        if path.stat().st_size>16384:raise ValueError('Oversized ticket')
        out=enroll(args.ledger,serialization.load_pem_public_key(Path(args.authorization_key).read_bytes()),json.loads(path.read_bytes()),args.agent,csr,x509.load_pem_x509_certificate(Path(args.ca_cert).read_bytes()),private(args.ca_key))
    write_new(args.out,out)
if __name__=='__main__':main()
