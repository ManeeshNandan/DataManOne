"""Operator-controlled offline agent CA. Private CA keys never enter the portal."""
from datetime import datetime,timedelta,timezone
import re, hashlib, argparse, os
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa,ed25519
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID


def identity(agent):
    if not isinstance(agent,str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9-]{0,53}',agent): raise ValueError('Invalid agent identifier')
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'dmo-agent-'+agent)])


def create_csr(agent):
    key=ec.generate_private_key(ec.SECP256R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(identity(agent)).sign(key,hashes.SHA256())
    return key,csr


def check_ca(ca,key,now):
    pub=lambda k:k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(ca.public_key())!=pub(key.public_key()):raise ValueError('CA key mismatch')
    if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:raise ValueError('CA expired or not yet valid')
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('CA certificate required')
    usage=ca.extensions.get_extension_for_class(x509.KeyUsage).value
    if not usage.key_cert_sign or not usage.crl_sign:raise ValueError('CA key usage unsuitable')


def issue(ca,key,csr,agent,days=30,now=None):
    now=now or datetime.now(timezone.utc);check_ca(ca,key,now)
    if type(days) is not int or not 1<=days<=90:raise ValueError('Invalid lifetime')
    if not csr.is_signature_valid or csr.subject!=identity(agent):raise ValueError('CSR identity/signature mismatch')
    public=csr.public_key()
    if not (isinstance(public,ec.EllipticCurvePublicKey) and public.curve.key_size>=256 or isinstance(public,rsa.RSAPublicKey) and public.key_size>=2048 or isinstance(public,ed25519.Ed25519PublicKey)):raise ValueError('Unsupported key')
    end=min(now+timedelta(days=days),ca.not_valid_after_utc)
    b=x509.CertificateBuilder().subject_name(identity(agent)).issuer_name(ca.subject).public_key(public).serial_number(x509.random_serial_number()).not_valid_before(max(now-timedelta(minutes=1),ca.not_valid_before_utc)).not_valid_after(end)
    b=b.add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),True).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(public),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),False)
    return b.sign(key,None if isinstance(key,ed25519.Ed25519PrivateKey) else hashes.SHA256())


def crl(ca,key,serials,days=1,now=None,previous=None):
    now=now or datetime.now(timezone.utc);check_ca(ca,key,now)
    if not 1<=days<=7:raise ValueError('Invalid CRL lifetime')
    entries={}
    if previous is not None:
        if previous.issuer!=ca.subject or not previous.is_signature_valid(ca.public_key()):raise ValueError('Invalid previous CRL')
        entries={r.serial_number:r for r in previous}
    for serial in serials:
        if type(serial) is not int or not 0<serial<2**159:raise ValueError('Invalid certificate serial')
        entries.setdefault(serial,x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now).build())
    b=x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now).next_update(min(now+timedelta(days=days),ca.not_valid_after_utc))
    for serial in sorted(entries):b=b.add_revoked_certificate(entries[serial])
    return b.sign(key,None if isinstance(key,ed25519.Ed25519PrivateKey) else hashes.SHA256())


def write_new(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    c=sub.add_parser('csr');c.add_argument('--agent',required=True);c.add_argument('--key-out',required=True);c.add_argument('--csr-out',required=True)
    for name in ('issue','crl'):
        c=sub.add_parser(name);c.add_argument('--ca-cert',required=True);c.add_argument('--ca-key',required=True);c.add_argument('--out',required=True)
        c.add_argument('--days',type=int,default=30 if name=='issue' else 1)
        if name=='issue':c.add_argument('--agent',required=True);c.add_argument('--csr',required=True)
        else:c.add_argument('--serial',action='append',default=[]);c.add_argument('--previous')
    a=p.parse_args()
    if a.cmd=='csr':
        key,request=create_csr(a.agent);write_new(a.key_out,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));write_new(a.csr_out,request.public_bytes(serialization.Encoding.PEM));return
    import getpass
    ca=x509.load_pem_x509_certificate(Path(a.ca_cert).read_bytes());password=getpass.getpass('CA key passphrase (empty for unencrypted key): ')
    key=serialization.load_pem_private_key(Path(a.ca_key).read_bytes(),password=password.encode() if password else None)
    if a.cmd=='issue':
        cert=issue(ca,key,x509.load_pem_x509_csr(Path(a.csr).read_bytes()),a.agent,a.days);write_new(a.out,cert.public_bytes(serialization.Encoding.PEM));print('Certificate SHA-256:',cert.fingerprint(hashes.SHA256()).hex())
    else:
        prev=x509.load_pem_x509_crl(Path(a.previous).read_bytes()) if a.previous else None
        result=crl(ca,key,[int(s,16) for s in a.serial],a.days,previous=prev);write_new(a.out,result.public_bytes(serialization.Encoding.PEM))
if __name__=='__main__':main()
