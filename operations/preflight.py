"""Production environment validation without printing secrets or modifying systems."""
import os, sys
from pathlib import Path
from urllib.parse import urlsplit
from operations.ha import database_options
from operations.setup_config import host


SECURITY_FLAGS = ('DMO_DEBUG', 'DMO_TRUST_PROXY', 'DMO_LOCAL_MFA', 'DMO_REQUIRE_AGENT_MTLS',
                  'DMO_SSO_ENABLED', 'DMO_LDAP_ENABLED', 'DMO_OIDC_ENABLED', 'DMO_SAML_ENABLED',
                  'DMO_EMAIL_TLS')


def flag_errors(env):
    return [name + ' must be 0 or 1' for name in SECURITY_FLAGS
            if name in env and env[name] not in ('0', '1')]


def valid_origin(value):
    try:
        if any(ord(c) <= 32 or ord(c) >= 127 for c in value) or '\\' in value:
            return False
        p = urlsplit(value)
        return (p.scheme == 'https' and bool(p.hostname) and host(p.hostname) == p.hostname
                and p.username is None and p.password is None and not p.path
                and not p.query and not p.fragment and '?' not in value and '#' not in value
                and (p.port is None or 1 <= p.port <= 65535)
                and p.netloc == p.hostname + (':' + str(p.port) if p.port is not None else ''))
    except (ValueError, TypeError):
        return False


def check(env):
    errors=flag_errors(env)
    if env.get('DMO_DEBUG')=='1':errors.append('Disable DMO_DEBUG')
    if len(env.get('DMO_SECRET_KEY',''))<50 or 'REPLACE' in env.get('DMO_SECRET_KEY','').upper() or env.get('DMO_SECRET_KEY','').startswith('django-insecure'):errors.append('Configure a unique secret key (at least 50 characters)')
    try:
        hosts = env.get('DMO_ALLOWED_HOSTS','').split(',')
        if not hosts or any(host(x.strip()) != x.strip().lower() for x in hosts): raise ValueError('Invalid host')
    except (ValueError, TypeError): errors.append('Configure explicit allowed hosts')
    origins = env.get('DMO_CSRF_ORIGINS','')
    if origins and any(not valid_origin(origin.strip()) for origin in origins.split(',')):
        errors.append('Configure explicit HTTPS CSRF origins without paths or credentials')
    if not env.get('DMO_DB_PASSWORD') or 'REPLACE' in env.get('DMO_DB_PASSWORD','').upper():errors.append('Configure database credentials')
    try:database_options(env)
    except (ValueError,KeyError,TypeError):errors.append('Invalid PostgreSQL primary-selection/TLS configuration')
    ca=env.get('DMO_DB_SSLROOTCERT','')
    if not ca or not Path(ca).is_absolute() or not Path(ca).is_file() or not os.access(ca, os.R_OK):errors.append('Configure readable PostgreSQL CA file')
    if env.get('DMO_REQUIRE_AGENT_MTLS')=='1' and env.get('DMO_TRUST_PROXY')!='1':errors.append('mTLS requires an isolated trusted proxy')
    if env.get('DMO_AGENT_CERT_MAP') and env.get('DMO_REQUIRE_AGENT_MTLS')!='1':
        errors.append('Agent certificate map requires mandatory mTLS')
    if env.get('DMO_SSO_ENABLED')=='1':
        if env.get('DMO_TRUST_PROXY')!='1':errors.append('Gateway SSO requires an isolated trusted proxy')
        if any(env.get(flag)=='1' for flag in ('DMO_LOCAL_MFA','DMO_OIDC_ENABLED','DMO_SAML_ENABLED')):
            errors.append('Gateway SSO cannot be combined with local MFA or direct federation')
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
