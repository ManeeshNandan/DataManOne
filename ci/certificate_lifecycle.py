"""Synthetic same-principal invalid client certificates for the hosted Kafka lab."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import ssl
import sys

from ci.tls_errors import peer_certificate_alert

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

INVALID = ('writer-expired','writer-future','writer-foreign')
CERTIFICATE_ALERTS = frozenset((
    'SSLV3_ALERT_CERTIFICATE_EXPIRED','SSLV3_ALERT_BAD_CERTIFICATE',
    'SSLV3_ALERT_CERTIFICATE_UNKNOWN','TLSV1_ALERT_UNKNOWN_CA',
))


def window(identity, now):
    if identity=='writer-expired':
        return now-timedelta(days=2),now-timedelta(days=1)
    if identity=='writer-future':
        return now+timedelta(days=1),now+timedelta(days=2)
    if identity=='writer-foreign':
        return now-timedelta(hours=1),now+timedelta(hours=12)
    raise ValueError('Unexpected invalid identity')


def certificate(root, name):
    return x509.load_pem_x509_certificate((root/(name+'.pem')).read_bytes())


def validate_fixtures(root, now):
    trusted=certificate(root,'ca')
    foreign=certificate(root,'other-ca')
    valid=certificate(root,'writer-next')
    valid.verify_directly_issued_by(trusted)
    if valid.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value!='dmo-writer-next':
        raise ValueError('Wrong authorized principal')
    if not valid.not_valid_before_utc<=now<valid.not_valid_after_utc:
        raise ValueError('Valid writer outside validity window')
    keys={valid.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)}
    serials={valid.serial_number}
    for name in INVALID:
        cert=certificate(root,name)
        cert.verify_directly_issued_by(foreign if name=='writer-foreign' else trusted)
        if cert.subject!=valid.subject or cert.serial_number in serials:
            raise ValueError('Fixture does not preserve principal or unique serial')
        serials.add(cert.serial_number)
        public=cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        key=serialization.load_pem_private_key((root/(name+'.key')).read_bytes(),password=None)
        if public in keys or key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=public:
            raise ValueError('Invalid fixture key')
        keys.add(public)
        if list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)!=[ExtendedKeyUsageOID.CLIENT_AUTH]:
            raise ValueError('Invalid client usage')
        start,end=cert.not_valid_before_utc,cert.not_valid_after_utc
        if not ((name=='writer-expired' and end<now)
                or (name=='writer-future' and now<start)
                or (name=='writer-foreign' and start<=now<end and foreign.subject!=trusted.subject)):
            raise ValueError('Invalid certificate time or trust fixture')


def generate(root, now):
    subject=certificate(root,'writer-next').subject
    for name in INVALID:
        ca_name='other-ca' if name=='writer-foreign' else 'ca'
        ca=certificate(root,ca_name)
        signing_key=serialization.load_pem_private_key((root/(ca_name+'.key')).read_bytes(),password=None)
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        start,end=window(name,now)
        cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject)
              .public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(start).not_valid_after(end)
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
              .sign(signing_key,hashes.SHA256()))
        with (root/(name+'.key')).open('xb') as stream:
            stream.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        with (root/(name+'.pem')).open('xb') as stream:
            stream.write(cert.public_bytes(serialization.Encoding.PEM))
    validate_fixtures(root,now)


def check_invalid_clients(root, ports, handshake):
    validate_fixtures(root,datetime.now(timezone.utc))
    for port in ports:
        for identity in INVALID:
            expected=('dmo-external'+str(port-19500),)
            if handshake(root,port,identity='writer-next')!=expected:
                raise RuntimeError('Valid writer control failed')
            try:
                handshake(root,port,identity=identity)
            except ssl.SSLCertVerificationError:
                # Client-side server verification failure is not proof of
                # broker-side rejection of an invalid client certificate.
                raise
            except ssl.SSLError as exc:
                if not peer_certificate_alert(exc,CERTIFICATE_ALERTS):
                    raise
            else:
                raise RuntimeError('Invalid same-principal certificate authenticated')
            if handshake(root,port,identity='writer-next')!=expected:
                raise RuntimeError('Valid writer control failed after denial')


def main():
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('Disposable hosted CI required')
    os.umask(0o077)
    generate(Path(sys.argv[1]),datetime.now(timezone.utc))


if __name__=='__main__':
    main()
