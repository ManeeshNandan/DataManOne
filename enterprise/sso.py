"""Optional JWT identity gateway: verified signature, issuer, audience and expiry.
No automatic provisioning or role mapping from untrusted claims.
"""
import os,json
from pathlib import Path

def verify_identity(token,key,issuer,audience,subjects,required_acr=None):
    import jwt
    claims=jwt.decode(token,key,algorithms=['RS256'],issuer=issuer,audience=audience,options={'require':['exp','iat','iss','aud','sub']},leeway=10)
    if required_acr and claims.get('acr')!=required_acr:raise ValueError('MFA assurance missing')
    username=subjects.get(claims['sub'])
    if not isinstance(username,str) or not username:raise ValueError('Identity not provisioned')
    return username

class GatewayIdentityMiddleware:
    def __init__(self,get_response):
        self.get_response=get_response
        self.key=Path(os.environ['DMO_SSO_PUBLIC_KEY']).read_text();self.subjects=json.loads(Path(os.environ['DMO_SSO_SUBJECT_MAP']).read_text());self.issuer=os.environ['DMO_SSO_ISSUER'];self.audience=os.environ['DMO_SSO_AUDIENCE'];self.acr=os.environ['DMO_SSO_REQUIRED_ACR']
        if not self.acr:raise ValueError('Required MFA assurance must be configured')
    def __call__(self,request):
        from django.contrib.auth import get_user_model,login,logout
        from django.http import HttpResponse
        if request.path.startswith('/api/v1/collector/') or request.path in ('/health/ready/','/health/metrics/'):return self.get_response(request)
        try:
            username=verify_identity(request.headers.get('X-DMO-Identity',''),self.key,self.issuer,self.audience,self.subjects,self.acr)
            user=get_user_model().objects.get(username=username,is_active=True)
        except Exception:
            if request.user.is_authenticated:logout(request)
            return HttpResponse('Verified identity gateway and MFA required.',status=401)
        if request.path in ('/accounts/login/','/admin/login/'):
            from django.shortcuts import redirect
            if not request.user.is_authenticated or request.user.pk!=user.pk:login(request,user,backend='django.contrib.auth.backends.ModelBackend')
            return redirect('dashboard')
        if not request.user.is_authenticated or request.user.pk!=user.pk:login(request,user,backend='django.contrib.auth.backends.ModelBackend')
        return self.get_response(request)
