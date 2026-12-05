"""Interactive production environment-file generator, not an OS installer."""
import argparse, getpass, os, re, secrets, ipaddress
from pathlib import Path


def host(value):
    try:return str(ipaddress.IPv4Address(value))
    except ValueError:pass
    if not isinstance(value,str) or len(value)>253 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?',label) for label in value.split('.')):raise ValueError('Invalid host name')
    return value.lower()


def env_value(value):
    # systemd EnvironmentFile double quoted syntax, not a shell script.
    if not isinstance(value,str) or any(ord(c)<32 or ord(c)==127 for c in value):raise ValueError('Control characters forbidden in configuration')
    return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'


def configuration(public_host,db_host,db_port,db_name,db_user,db_password,ca_path,local_mfa=True, native_proxy=False):
    public_host=host(public_host);db_host=host(db_host)
    if type(db_port) is not int or not 1<=db_port<=65535 or not db_password:raise ValueError('Invalid database settings')
    for value in (db_name,db_user):
        if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_]{0,62}',value):raise ValueError('Invalid database or role identifier')
    if not Path(ca_path).is_absolute():raise ValueError('CA path must be absolute')
    values={'DMO_DEBUG':'0','DMO_SECRET_KEY':secrets.token_urlsafe(64),'DMO_ALLOWED_HOSTS':public_host,'DMO_CSRF_ORIGINS':'https://'+public_host,'DMO_DB_HOST':db_host,'DMO_DB_PORT':str(db_port),'DMO_DB_NAME':db_name,'DMO_DB_USER':db_user,'DMO_DB_PASSWORD':db_password,'DMO_DB_SSLMODE':'verify-full','DMO_DB_SSLROOTCERT':ca_path,'DMO_LOCAL_MFA':'1' if local_mfa else '0'}
    if native_proxy:
        values['DMO_TRUST_PROXY']='1'
        values['DMO_METRICS_TOKEN']=secrets.token_urlsafe(48)
    if local_mfa:
        from cryptography.fernet import Fernet
        values['DMO_MFA_KEY']=Fernet.generate_key().decode()
    return '# DataManOne production environment. Private. Do not source as shell code.\n'+''.join(f'{k}={env_value(v)}\n' for k,v in values.items())


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True);p.add_argument('--native-nginx',action='store_true',help='Enable trusted proxy and a generated metrics token for loopback-only Nginx deployments');a=p.parse_args()
    if Path(a.out).exists():p.error('Refusing to overwrite existing configuration')
    web=input('Public HTTPS hostname: ').strip();db=input('PostgreSQL hostname: ').strip();port=int(input('PostgreSQL port [5432]: ').strip() or '5432');name=input('Database name [datamanone]: ').strip() or 'datamanone';user=input('Database role [datamanone]: ').strip() or 'datamanone';password=getpass.getpass('Database password: ');ca=input('Absolute path to PostgreSQL trusted CA certificate: ').strip()
    if not Path(ca).is_file():p.error('CA certificate must exist on this machine')
    config=configuration(web,db,port,name,user,password,ca,native_proxy=a.native_nginx)
    with os.fdopen(os.open(a.out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:f.write(config);f.flush();os.fsync(f.fileno())
    print('Configuration saved privately. Complete TLS reverse proxy and service configuration, then run Django deployment checks. No services have been installed.')
if __name__=='__main__':main()
