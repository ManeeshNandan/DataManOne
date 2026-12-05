"""Production environment validation without printing secrets or modifying systems."""
import os, sys
from pathlib import Path
from operations.ha import database_options
from operations.setup_config import host


def check(env):
    errors=[]
    if env.get('DMO_DEBUG')=='1':errors.append('Disable DMO_DEBUG')
    if len(env.get('DMO_SECRET_KEY',''))<50 or 'REPLACE' in env.get('DMO_SECRET_KEY','').upper() or env.get('DMO_SECRET_KEY','').startswith('django-insecure'):errors.append('Configure a unique secret key (at least 50 characters)')
    try:
        hosts = env.get('DMO_ALLOWED_HOSTS','').split(',')
        if not hosts or any(host(x.strip()) != x.strip().lower() for x in hosts): raise ValueError('Invalid host')
    except (ValueError, TypeError): errors.append('Configure explicit allowed hosts')
    if not env.get('DMO_DB_PASSWORD') or 'REPLACE' in env.get('DMO_DB_PASSWORD','').upper():errors.append('Configure database credentials')
    try:database_options(env)
    except (ValueError,KeyError,TypeError):errors.append('Invalid PostgreSQL primary-selection/TLS configuration')
    ca=env.get('DMO_DB_SSLROOTCERT','')
    if not ca or not Path(ca).is_absolute() or not Path(ca).is_file() or not os.access(ca, os.R_OK):errors.append('Configure readable PostgreSQL CA file')
    if env.get('DMO_REQUIRE_AGENT_MTLS')=='1' and env.get('DMO_TRUST_PROXY')!='1':errors.append('mTLS requires an isolated trusted proxy')
    if env.get('DMO_LOCAL_MFA')=='1':
        from cryptography.fernet import Fernet
        try:Fernet(env.get('DMO_MFA_KEY','').encode())
        except (ValueError,TypeError):errors.append('Configure a valid MFA key')
    return errors


def main():
    errors=check(os.environ)
    for error in errors:print(error,file=sys.stderr)
    if not errors:print('Configuration checks passed; live TLS, database, storage and recovery validation still required.')
    return bool(errors)

if __name__=='__main__':sys.exit(main())
