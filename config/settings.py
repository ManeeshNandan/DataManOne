import os
from secrets import token_urlsafe
from pathlib import Path
from django.core.exceptions import ImproperlyConfigured
BASE_DIR = Path(__file__).resolve().parent.parent
from operations.preflight import check as production_config_errors, flag_errors
_invalid_flags = flag_errors(os.environ)
if _invalid_flags:
    raise ImproperlyConfigured('; '.join(_invalid_flags))
DEBUG = os.getenv('DMO_DEBUG', '0') == '1'
if not DEBUG:
    _config_errors = production_config_errors(os.environ)
    if _config_errors:
        raise ImproperlyConfigured('; '.join(_config_errors))
SECRET_KEY = os.getenv('DMO_SECRET_KEY', '')
if not SECRET_KEY:
    if not DEBUG:
        raise ImproperlyConfigured('DMO_SECRET_KEY is required outside development')
    SECRET_KEY = 'django-insecure-' + token_urlsafe(48)
ALLOWED_HOSTS = [x.strip() for x in os.getenv('DMO_ALLOWED_HOSTS', 'localhost,127.0.0.1').split(',') if x.strip()]
CSRF_TRUSTED_ORIGINS = [x.strip() for x in os.getenv('DMO_CSRF_ORIGINS','').split(',') if x.strip()]
INSTALLED_APPS = ['django.contrib.admin','django.contrib.auth','django.contrib.contenttypes','django.contrib.sessions','django.contrib.messages','django.contrib.staticfiles','dam.apps.DamConfig']
MIDDLEWARE = ['operations.privacy.NoStoreMiddleware','django.middleware.security.SecurityMiddleware','django.contrib.sessions.middleware.SessionMiddleware','django.middleware.common.CommonMiddleware','django.middleware.csrf.CsrfViewMiddleware','django.contrib.auth.middleware.AuthenticationMiddleware','django.contrib.messages.middleware.MessageMiddleware','django.middleware.clickjacking.XFrameOptionsMiddleware']
ROOT_URLCONF = 'config.urls'
TEMPLATES = [{'BACKEND':'django.template.backends.django.DjangoTemplates','DIRS':[BASE_DIR/'templates'],'APP_DIRS':True,'OPTIONS':{'context_processors':['django.template.context_processors.request','django.contrib.auth.context_processors.auth','django.contrib.messages.context_processors.messages']}}]
WSGI_APPLICATION = 'config.wsgi.application'
ASGI_APPLICATION = 'config.asgi.application'
if os.getenv('DMO_DB_HOST'):
    from operations.ha import database_options
    try:
        db_options = database_options(os.environ)
    except (ValueError, KeyError) as exc:
        raise ImproperlyConfigured('Invalid PostgreSQL connection configuration') from exc
    DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'NAME': os.getenv('DMO_DB_NAME','datamanone'), 'USER': os.getenv('DMO_DB_USER','datamanone'), 'PASSWORD': os.environ['DMO_DB_PASSWORD'], **db_options}}
else:
    if not DEBUG: raise ImproperlyConfigured('Production requires PostgreSQL')
    DATABASES = {'default':{'ENGINE':'django.db.backends.sqlite3','NAME':BASE_DIR/'db.sqlite3'}}
AUTH_PASSWORD_VALIDATORS = [{'NAME':'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},{'NAME':'django.contrib.auth.password_validation.MinimumLengthValidator','OPTIONS':{'min_length':12}},{'NAME':'django.contrib.auth.password_validation.CommonPasswordValidator'},{'NAME':'django.contrib.auth.password_validation.NumericPasswordValidator'}]
PASSWORD_HASHERS = ['django.contrib.auth.hashers.Argon2PasswordHasher','django.contrib.auth.hashers.PBKDF2PasswordHasher']
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True
STATIC_URL = '/static/'
STATICFILES_DIRS = [BASE_DIR/'static']
STATIC_ROOT = BASE_DIR/'staticfiles'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'dashboard'
LOGOUT_REDIRECT_URL = 'login'
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_AGE = 3600
SECURE_SSL_REDIRECT = not DEBUG
SECURE_HSTS_SECONDS = 0 if DEBUG else 31536000
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'same-origin'
# Enable only behind a trusted reverse proxy which overwrites this header.
if os.getenv('DMO_TRUST_PROXY') == '1': SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO','https')
DATA_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
EMAIL_BACKEND = os.getenv('DMO_EMAIL_BACKEND','django.core.mail.backends.console.EmailBackend' if DEBUG else 'django.core.mail.backends.smtp.EmailBackend')
EMAIL_HOST = os.getenv('DMO_EMAIL_HOST','localhost')
EMAIL_PORT = int(os.getenv('DMO_EMAIL_PORT','587'))
EMAIL_HOST_USER = os.getenv('DMO_EMAIL_USER','')
EMAIL_HOST_PASSWORD = os.getenv('DMO_EMAIL_PASSWORD','')
EMAIL_USE_TLS = os.getenv('DMO_EMAIL_TLS','1') == '1'
EMAIL_TIMEOUT = 15
DEFAULT_FROM_EMAIL = os.getenv('DMO_FROM_EMAIL','datamanone@localhost')
# Optional SSO-only mode. IdP authenticates LDAP/AD/SAML/OIDC users and enforces MFA.
if os.getenv('DMO_SSO_ENABLED')=='1':
    MIDDLEWARE.insert(MIDDLEWARE.index('django.contrib.auth.middleware.AuthenticationMiddleware')+1,'enterprise.sso.GatewayIdentityMiddleware')

# Shared rate limits and optional local MFA. SSO remains an alternative authentication profile.
if os.getenv('DMO_LOCAL_MFA')=='1':
    if os.getenv('DMO_SSO_ENABLED')=='1': raise ImproperlyConfigured('Choose local MFA or identity-gateway MFA')
    from cryptography.fernet import Fernet
    try: Fernet(os.environ['DMO_MFA_KEY'].encode())
    except (KeyError,ValueError) as exc: raise ImproperlyConfigured('A valid DMO_MFA_KEY is required') from exc
MIDDLEWARE.insert(MIDDLEWARE.index('django.contrib.auth.middleware.AuthenticationMiddleware')+1,'governance.auth.SecurityMiddleware')
if os.getenv('DMO_LDAP_ENABLED')=='1':
    AUTHENTICATION_BACKENDS=['governance.ldap_backend.DirectoryBackend']
    # Local emergency access is deliberately limited to explicitly listed accounts.
    AUTHENTICATION_BACKENDS.append('governance.ldap_backend.BreakGlassBackend')
# Federated identities use explicitly provisioned local users. Gateway mode is separate.
if os.getenv('DMO_SSO_ENABLED')=='1' and (os.getenv('DMO_OIDC_ENABLED')=='1' or os.getenv('DMO_SAML_ENABLED')=='1'):
    raise ImproperlyConfigured('Choose gateway SSO or direct OIDC/SAML')
if os.getenv('DMO_OIDC_ENABLED')=='1' or os.getenv('DMO_SAML_ENABLED')=='1':
    if not DEBUG and not SESSION_COOKIE_SECURE:raise ImproperlyConfigured('Secure session cookies required')
    # ModelBackend is used only to recover the authenticated session, not necessarily to authenticate passwords.
    if os.getenv('DMO_LDAP_ENABLED')=='1':
        AUTHENTICATION_BACKENDS.append('governance.identity_backend.SessionOnlyBackend')

if os.getenv('DMO_AGENT_CERT_MAP') and (os.getenv('DMO_REQUIRE_AGENT_MTLS')!='1' or os.getenv('DMO_TRUST_PROXY')!='1'):
    raise ImproperlyConfigured('Agent certificate binding requires a trusted mTLS proxy')

# mTLS headers are meaningful only at an isolated origin behind a proxy that
# verifies certificates and overwrites both verification and certificate headers.
if os.getenv('DMO_REQUIRE_AGENT_MTLS')=='1' and os.getenv('DMO_TRUST_PROXY')!='1':
    raise ImproperlyConfigured('Agent mTLS requires explicitly configured trusted proxy')
