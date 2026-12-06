"""Direct OIDC authorization code + PKCE. Configured HTTPS endpoints and pinned signing key.
No auto-provisioning; issuer/subject mapping and required MFA ACR are explicit.
"""
import base64,hashlib,os,time,hmac
from urllib.parse import urlencode,urlsplit
from urllib.request import Request,build_opener,HTTPSHandler,ProxyHandler
import ssl
from enterprise.sinks import NoRedirect
from engine.strict_json import decode

def https_url(url):
    if not isinstance(url,str) or not url or any(ord(c)<=32 or ord(c)>=127 for c in url) or '\\' in url:
        raise ValueError('Fixed HTTPS URL required')
    u=urlsplit(url)
    if u.port is not None and not 1<=u.port<=65535:raise ValueError('Invalid HTTPS port')
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or u.query:raise ValueError('Fixed HTTPS URL required')
    return url

def pkce(verifier):return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()

def claims(token,key,issuer,client_id,nonce,acr,now=None):
    import jwt
    if not acr:raise ValueError('MFA assurance required')
    c=jwt.decode(token,key,algorithms=['RS256'],audience=client_id,issuer=issuer,options={'require':['exp','iat','iss','aud','sub','nonce','auth_time','acr']},leeway=10)
    now=time.time() if now is None else now
    if not isinstance(c['nonce'],str) or not hmac.compare_digest(c['nonce'],nonce) or c['acr']!=acr:raise ValueError('Nonce or assurance mismatch')
    if type(c['auth_time']) is not int or not now-600<=c['auth_time']<=now+10:raise ValueError('Stale authentication')
    if ('azp' in c and c['azp']!=client_id) or (isinstance(c['aud'],list) and len(c['aud'])>1 and c.get('azp')!=client_id):raise ValueError('Authorized party mismatch')
    return c['sub']

def exchange(code,verifier):
    client=os.environ['DMO_OIDC_CLIENT_ID'];secret=os.environ['DMO_OIDC_CLIENT_SECRET'];url=https_url(os.environ['DMO_OIDC_TOKEN_URL'])
    # Client secret via HTTP Basic; no redirects, no token or code logging.
    from urllib.parse import quote_plus
    auth=base64.b64encode((quote_plus(client)+':'+quote_plus(secret)).encode()).decode()
    data=urlencode({'grant_type':'authorization_code','code':code,'redirect_uri':https_url(os.environ['DMO_OIDC_REDIRECT_URI']),'code_verifier':verifier}).encode()
    req=Request(url,data=data,headers={'Authorization':'Basic '+auth,'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},method='POST')
    with build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=os.getenv('DMO_OIDC_CA') or None)),NoRedirect()).open(req,timeout=10) as r:body=r.read(262145)
    return token_response(body)


def token_response(body):
    value=decode(body,max_bytes=262144,max_depth=8,max_nodes=2048)
    if not isinstance(value,dict) or 'error' in value:
        raise ValueError('Invalid OIDC token response')
    token=value.get('id_token')
    if not isinstance(token,str) or not 1<=len(token)<=65536 or any(ord(c)<=32 or ord(c)>=127 for c in token):
        raise ValueError('Invalid OIDC identity token')
    return token
