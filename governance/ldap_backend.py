"""LDAP/AD auth via TLS and a service search account. Existing local accounts only."""
import os,ssl
from django.contrib.auth.backends import ModelBackend
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied

class DirectoryBackend(ModelBackend):
    def authenticate(self,request,username=None,password=None,**kwargs):
        if not username or not password:return None
        if username in os.getenv('DMO_LDAP_BREAKGLASS','').split(','):return None
        import ldap3
        from ldap3.utils.conv import escape_filter_chars
        if not 1<=len(username)<=150:raise PermissionDenied
        try:
            server=ldap3.Server(os.environ['DMO_LDAP_HOST'],port=int(os.getenv('DMO_LDAP_PORT','636')),use_ssl=True,tls=ldap3.Tls(validate=ssl.CERT_REQUIRED,ca_certs_file=os.getenv('DMO_LDAP_CA') or None,valid_names=[os.environ['DMO_LDAP_HOST']]),connect_timeout=5,get_info=ldap3.NONE)
            attribute=os.getenv('DMO_LDAP_USERNAME_ATTR','sAMAccountName')
            if attribute not in ('sAMAccountName','uid','userPrincipalName'):raise ValueError('Unsupported directory attribute')
            with ldap3.Connection(server,user=os.environ['DMO_LDAP_BIND_DN'],password=os.environ['DMO_LDAP_BIND_PASSWORD'],auto_bind=True,receive_timeout=5,raise_exceptions=True,auto_referrals=False) as conn:
                ok=conn.search(os.environ['DMO_LDAP_BASE'],f'(&({attribute}={escape_filter_chars(username)})(objectClass=person))',attributes=['distinguishedName'],size_limit=2)
                if not ok or conn.result.get('result')!=0 or conn.result.get('referrals') or len(conn.entries)!=1 or any(row.get('type')=='searchResRef' for row in conn.response):raise PermissionDenied
                dn=conn.entries[0].entry_dn
            with ldap3.Connection(server,user=dn,password=password,auto_bind=True,receive_timeout=5,raise_exceptions=True,auto_referrals=False):pass
            user=get_user_model().objects.get(username=username)
            if self.user_can_authenticate(user):return user
        except Exception:raise PermissionDenied('Directory authentication failed')
        raise PermissionDenied

class BreakGlassBackend(ModelBackend):
    def authenticate(self,request,username=None,password=None,**kwargs):
        if username not in os.getenv('DMO_LDAP_BREAKGLASS','').split(','):return None
        user=super().authenticate(request,username,password,**kwargs)
        return user if user and user.is_superuser else None
