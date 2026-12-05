"""Direct identity login routes. Challenges are one-time across web replicas."""
import hashlib,hmac,json,os,secrets
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlencode,urlsplit
from django.contrib.auth import get_user_model,login
from django.db import transaction
from django.http import HttpResponse,HttpResponseForbidden
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.http import require_GET,require_POST
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.cache import never_cache
from dam.models import IdentityChallenge
from dam.services import audit
from . import oidc

def digest(value):return hashlib.sha256(value.encode()).hexdigest()

def begin(kind,binding,payload,state=None):
    state=state or secrets.token_urlsafe(32)
    IdentityChallenge.objects.create(key=digest(state),kind=kind,binding=digest(binding),payload=payload,expires_at=timezone.now()+timedelta(minutes=5))
    return state

@transaction.atomic
def consume(kind,state,binding):
    if not isinstance(state,str) or not 30<=len(state)<=128 or not binding:raise ValueError('Missing challenge')
    obj=IdentityChallenge.objects.select_for_update().get(key=digest(state),kind=kind)
    if obj.expires_at<=timezone.now() or not hmac.compare_digest(obj.binding,digest(binding)):raise ValueError('Invalid challenge')
    payload=obj.payload;obj.delete();return payload

def complete(request,subject,env):
    mapping=json.loads(Path(os.environ[env]).read_text());username=mapping[subject]
    user=get_user_model().objects.get(username=username,is_active=True)
    login(request,user,backend='governance.identity_backend.SessionOnlyBackend' if os.getenv('DMO_LDAP_ENABLED')=='1' else 'django.contrib.auth.backends.ModelBackend')
    # If local MFA is enabled, still require local MFA; no assurance translation here.
    audit(None,user,'federated_login');return redirect('dashboard')

def denied():return HttpResponseForbidden('Identity verification failed. Contact your administrator.')

@never_cache
@require_GET
def oidc_start(request):
    if os.getenv('DMO_OIDC_ENABLED')!='1':return denied()
    from .auth import allowed_attempt
    if not allowed_attempt('oidc:'+request.META.get('REMOTE_ADDR','unknown'),limit=60):return HttpResponse(status=429)
    try:
        nonce=secrets.token_urlsafe(32);verifier=secrets.token_urlsafe(64);binding=secrets.token_urlsafe(32)
        request.session['dmo_oidc_binding']=binding
        state=begin('oidc',binding,{'nonce':nonce,'verifier':verifier})
        params={'response_type':'code','scope':'openid','client_id':os.environ['DMO_OIDC_CLIENT_ID'],'redirect_uri':oidc.https_url(os.environ['DMO_OIDC_REDIRECT_URI']),'state':state,'nonce':nonce,'code_challenge':oidc.pkce(verifier),'code_challenge_method':'S256','max_age':'300','acr_values':os.environ['DMO_OIDC_ACR']}
        return redirect(oidc.https_url(os.environ['DMO_OIDC_AUTH_URL'])+'?'+urlencode(params))
    except Exception:return denied()

@never_cache
@require_GET
def oidc_callback(request):
    if os.getenv('DMO_OIDC_ENABLED')!='1':return denied()
    try:
        if 'error' in request.GET or len(request.GET.getlist('state'))!=1 or len(request.GET.getlist('code'))!=1:raise ValueError('Invalid callback')
        data=consume('oidc',request.GET['state'],request.session.pop('dmo_oidc_binding',''))
        code=request.GET['code']
        if not 1<=len(code)<=4096:raise ValueError('Invalid code')
        token=oidc.exchange(code,data['verifier']);subject=oidc.claims(token,Path(os.environ['DMO_OIDC_SIGNING_KEY']).read_text(),oidc.https_url(os.environ['DMO_OIDC_ISSUER']),os.environ['DMO_OIDC_CLIENT_ID'],data['nonce'],os.environ['DMO_OIDC_ACR'])
        return complete(request,subject,'DMO_OIDC_SUBJECT_MAP')
    except Exception:return denied()

def saml_auth(request,post=None):
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    cfg=json.loads(Path(os.environ['DMO_SAML_SETTINGS']).read_text());security=cfg.get('security',{})
    if cfg.get('strict') is not True or cfg.get('debug') is True or not all(security.get(k) is True for k in ('wantMessagesSigned','wantAssertionsSigned','rejectUnsolicitedResponsesWithInResponseTo','rejectDeprecatedAlgorithm')):raise ValueError('Strict signed SAML required')
    if not cfg.get('idp',{}).get('x509cert') and not cfg.get('idp',{}).get('x509certMulti',{}).get('signing'):raise ValueError('Pinned IdP signing certificate required')
    context=security.get('requestedAuthnContext')
    if not isinstance(context,list) or not context or security.get('requestedAuthnContextComparison')!='exact' or security.get('failOnAuthnContextMismatch') is not True:raise ValueError('Exact authentication assurance required')
    # Use pinned external ACS address, not request Host or forwarding headers.
    acs=urlsplit(oidc.https_url(cfg['sp']['assertionConsumerService']['url']))
    req={'https':'on','http_host':acs.netloc,'server_port':acs.port or 443,'script_name':acs.path if post is not None else request.path,'get_data':{},'post_data':post or {}}
    return OneLogin_Saml2_Auth(req,old_settings=cfg)

@never_cache
@require_GET
def saml_start(request):
    if os.getenv('DMO_SAML_ENABLED')!='1' or not request.is_secure():return denied()
    from .auth import allowed_attempt
    if not allowed_attempt('saml:'+request.META.get('REMOTE_ADDR','unknown'),limit=60):return HttpResponse(status=429)
    try:
        state=secrets.token_urlsafe(32);binding=secrets.token_urlsafe(32);auth=saml_auth(request)
        target=auth.login(return_to=state)
        if urlsplit(target).scheme!='https':raise ValueError('HTTPS required')
        request_id=auth.get_last_request_id()
        if not request_id:raise ValueError('Missing AuthnRequest ID')
        begin('saml',binding,{'request_id':request_id},state)
        response=redirect(target);response.set_cookie('__Host-dmo-saml',binding,max_age=300,secure=True,httponly=True,samesite='None',path='/');return response
    except Exception:return denied()

@csrf_exempt
@never_cache
@require_POST
def saml_callback(request):
    # Only IdP POST is exempt; one-time RelayState + browser cookie bind the request.
    if os.getenv('DMO_SAML_ENABLED')!='1' or not request.is_secure():return denied()
    try:
        if len(request.POST.getlist('RelayState'))!=1 or len(request.POST.getlist('SAMLResponse'))!=1:raise ValueError('Invalid response')
        state=request.POST['RelayState'];payload=consume('saml',state,request.COOKIES.get('__Host-dmo-saml',''))
        auth=saml_auth(request,{'SAMLResponse':request.POST['SAMLResponse'],'RelayState':state})
        auth.process_response(request_id=payload['request_id'])
        if auth.get_errors() or not auth.is_authenticated() or not auth.get_nameid():raise ValueError('SAML failed')
        response=complete(request,auth.get_nameid(),'DMO_SAML_SUBJECT_MAP')
    except Exception:response=denied()
    response.delete_cookie('__Host-dmo-saml',path='/',samesite='None');return response
