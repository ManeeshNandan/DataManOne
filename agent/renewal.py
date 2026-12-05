"""Controlled certificate renewal with local key rotation and checked activation.
The CSR is exported for approval on the separate CA host. No CA secrets here.
Transfer approved certificates through an authenticated operator-managed channel.
"""
import argparse
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from agent.certificates import create_csr, identity, write_new
from agent.lifecycle import (locked, private_dir, pointer_value, activate, recover,
                             local_command, read_json, sync_dir)


def bounded(path, limit=32768):
    with Path(path).open('rb') as stream: raw=stream.read(limit+1)
    if len(raw)>limit: raise ValueError('Certificate material too large')
    return raw


def fingerprint(cert): return cert.fingerprint(hashes.SHA256()).hex()


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def validate_certificate(cert, ca, key, agent, now=None, min_days=1):
    now=now or datetime.now(timezone.utc)
    if cert.subject!=identity(agent) or public_bytes(cert.public_key())!=public_bytes(key.public_key()):
        raise ValueError('Certificate identity or private key mismatch')
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Trusted CA certificate required')
    if not ca.not_valid_before_utc<=now<ca.not_valid_after_utc:
        raise ValueError('CA not currently valid')
    cert.verify_directly_issued_by(ca)
    if not cert.not_valid_before_utc<=now or cert.not_valid_after_utc<=now+timedelta(days=min_days) or cert.not_valid_after_utc>ca.not_valid_after_utc:
        raise ValueError('Certificate validity unsuitable')
    if cert.not_valid_after_utc-now>timedelta(days=90):raise ValueError('Certificate lifetime exceeds policy')
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or ExtendedKeyUsageOID.CLIENT_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError('Client leaf certificate required')
    usage=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    if not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
        raise ValueError('Certificate key usage unsuitable')
    return fingerprint(cert)


def load_key(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077:
        raise ValueError('Private key must be service-owned and private (0600)')
    return serialization.load_pem_private_key(bounded(path), password=None)


def status(root, agent, ca, now=None, renew_days=7):
    now=now or datetime.now(timezone.utc)
    if type(renew_days) is not int or not 1<=renew_days<=30: raise ValueError('Renewal window must be 1–30 days')
    private_dir(root/'identities');current=pointer_value(root,'identities');folder=private_dir(root/'identities'/current)
    cert=x509.load_pem_x509_certificate(bounded(folder/'client.pem'))
    validate_certificate(cert,ca,load_key(folder/'client.key'),agent,now,min_days=0)
    return {'fingerprint':fingerprint(cert),'expires':cert.not_valid_after_utc.isoformat(),
            'renewal_due':cert.not_valid_after_utc<=now+timedelta(days=renew_days)}


def prepare(root, agent, ca, now=None, renew_days=7):
    """Idempotently prepare CSR when due. Existing pending key is never overwritten."""
    with locked(root) as root:
        result=status(root,agent,ca,now,renew_days)
        if not result['renewal_due']:return None
        pending=root/'pending';pending.mkdir(mode=0o700,exist_ok=True);private_dir(pending)
        keyfile=pending/'client.key';csrfile=pending/'request.csr'
        if csrfile.exists():
            key=load_key(keyfile);csr=x509.load_pem_x509_csr(bounded(csrfile))
            if not csr.is_signature_valid or csr.subject!=identity(agent) or public_bytes(csr.public_key())!=public_bytes(key.public_key()):raise ValueError('Pending CSR mismatch')
            return csrfile
        if keyfile.exists():
            # Recover interruption after writing the key but before the CSR.
            key=load_key(keyfile);csr=x509.CertificateSigningRequestBuilder().subject_name(identity(agent)).sign(key,hashes.SHA256())
        else:
            key,csr=create_csr(agent);write_new(keyfile,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        write_new(csrfile,csr.public_bytes(serialization.Encoding.PEM));sync_dir(pending);return csrfile


def install_approved(root, agent, ca, cert_path, restart, health, now=None):
    with locked(root) as root:
        recover(root,'identities',restart,health)
        private_dir(root/'identities');pending=private_dir(root/'pending');key=load_key(pending/'client.key')
        csr=x509.load_pem_x509_csr(bounded(pending/'request.csr'));cert=x509.load_pem_x509_certificate(bounded(cert_path))
        if not csr.is_signature_valid or csr.subject!=identity(agent) or public_bytes(csr.public_key())!=public_bytes(key.public_key()):raise ValueError('Pending CSR mismatch')
        name=validate_certificate(cert,ca,key,agent,now)
        current=pointer_value(root,'identities');old=x509.load_pem_x509_certificate(bounded(root/'identities'/current/'client.pem'))
        if fingerprint(old)==name:
            health();clear_pending(root,pending);return name
        if cert.not_valid_after_utc<=old.not_valid_after_utc:raise ValueError('Replacement must extend certificate validity')
        target=root/'identities'/name
        if target.exists():
            private_dir(target)
            if fingerprint(x509.load_pem_x509_certificate(bounded(target/'client.pem')))!=name or public_bytes(load_key(target/'client.key').public_key())!=public_bytes(key.public_key()):raise ValueError('Existing identity mismatch')
        else:
            import tempfile
            with tempfile.TemporaryDirectory(dir=root/'identities') as tmp:
                staging=Path(tmp)/'identity';staging.mkdir(mode=0o700)
                write_new(staging/'client.key',bounded(pending/'client.key'));write_new(staging/'client.pem',cert.public_bytes(serialization.Encoding.PEM));sync_dir(staging)
                os.rename(staging,target);sync_dir(target.parent)
        activate(root,'identities',name,restart,health)
        # Preserve the old identity for rollback. Remove only the now-installed pending files.
        clear_pending(root,pending)
        return name


def clear_pending(root,pending):
    import shutil
    retired=root/('completed-'+secrets.token_hex(16));os.rename(pending,retired);sync_dir(root)
    shutil.rmtree(retired);sync_dir(root)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True);p.add_argument('--agent',required=True);p.add_argument('--ca',required=True);p.add_argument('--renew-days',type=int,default=7)
    sub=p.add_subparsers(dest='cmd',required=True);sub.add_parser('status');sub.add_parser('prepare');a=sub.add_parser('activate');a.add_argument('--certificate',required=True);a.add_argument('--config',required=True);a=sub.add_parser('recover');a.add_argument('--config',required=True);args=p.parse_args()
    root=private_dir(args.root);ca=x509.load_pem_x509_certificate(bounded(args.ca))
    if args.cmd=='status':
        import json
        print(json.dumps(status(root,args.agent,ca,renew_days=args.renew_days)));return
    if args.cmd=='prepare':print(prepare(root,args.agent,ca,renew_days=args.renew_days) or 'Not due');return
    cfg=read_json(args.config)
    if set(cfg)!={'restart','health','timeout'}:raise ValueError('Invalid local service configuration')
    restart=lambda:local_command(cfg['restart'],cfg['timeout']);health=lambda:local_command(cfg['health'],cfg['timeout'])
    if args.cmd=='activate':print(install_approved(root,args.agent,ca,args.certificate,restart,health))
    else:
        with locked(root) as root:print('Recovered' if recover(root,'identities',restart,health) else 'No interrupted activation')
if __name__=='__main__':main()
