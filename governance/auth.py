"""Optional local TOTP, replay protection and shared database rate limiting."""
import hashlib, hmac, os, secrets, time, ipaddress
from cryptography.fernet import Fernet
from django.conf import settings
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import redirect,render
from django.contrib.auth.decorators import login_required
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from dam.models import RateBucket,UserMFA
from .logic import verify_totp
from .session_security import verified, mark_verified
from .mfa_provisioning import enrollment_token


def allowed_attempt(identity,limit=10,seconds=300):
    key=hashlib.sha256(identity.encode()).hexdigest();window=int(time.time())//seconds
    with transaction.atomic():
        bucket,_=RateBucket.objects.select_for_update().get_or_create(key=key,defaults={'window':window})
        if bucket.window!=window:bucket.window=window;bucket.count=0
        if bucket.count>=limit:return False
        bucket.count+=1;bucket.save(update_fields=['window','count']);return True


def fernet():return Fernet(os.environ['DMO_MFA_KEY'].encode())
def recovery_hash(code):return hmac.new(settings.SECRET_KEY.encode(),code.encode(),hashlib.sha256).hexdigest()


class SecurityMiddleware:
    def __init__(self,get_response):self.get_response=get_response
    def __call__(self,request):
        path=request.path
        remote=request.META.get('REMOTE_ADDR','unknown')
        if os.getenv('DMO_TRUST_PROXY')=='1':
            try:remote=str(ipaddress.ip_address(request.META.get('HTTP_X_REAL_IP','')))
            except ValueError:pass
        if request.method=='POST' and path in ('/accounts/login/','/admin/login/') and not allowed_attempt('login:'+remote,limit=60):return HttpResponse('Too many attempts; retry later.',status=429)
        if request.method=='POST' and path.startswith('/api/v1/collector/'):
            if os.getenv('DMO_REQUIRE_AGENT_MTLS')=='1' and request.META.get('HTTP_X_DMO_MTLS')!='SUCCESS':return HttpResponse('Client certificate required.',status=403)
            # A trusted reverse proxy must overwrite this header; never expose the origin.
            if not allowed_attempt('agent:'+remote,limit=12000):return HttpResponse('Rate limit exceeded.',status=429)
        if os.getenv('DMO_LOCAL_MFA')=='1' and request.user.is_authenticated and not path.startswith('/api/v1/collector/') and path not in ('/health/ready/','/health/metrics/'):
            if path not in ('/accounts/mfa/','/accounts/logout/') and not verified(request.session,request.user.pk):return redirect('local_mfa')
        return self.get_response(request)


@login_required
@never_cache
@sensitive_post_parameters('code')
def mfa(request):
    if os.getenv('DMO_LOCAL_MFA')!='1':return redirect('dashboard')
    if verified(request.session,request.user.pk):return redirect('dashboard')
    # Initial secrets are provisioned out of band, never disclosed in a password-only session.
    from dam.services import audit
    error='';codes=[]
    with transaction.atomic():
        row=UserMFA.objects.select_for_update().filter(user=request.user).first()
        token=enrollment_token(row.encrypted_secret,row.enabled) if row else None
        if not token:
            return render(request,'governance/mfa.html',{'error':'Contact your administrator for out-of-band authenticator enrollment.','unprovisioned':True},status=403)
        secret=fernet().decrypt(token.encode()).decode()
        if request.method=='POST':
            if not allowed_attempt('mfa:'+str(request.user.pk),limit=8):error='Too many attempts; retry later.'
            else:
                code=request.POST.get('code','').strip();counter=verify_totp(secret,code,last=row.last_counter)
                recovered=recovery_hash(code) if row.enabled else None
                if counter is not None or (recovered is not None and recovered in row.recovery_hashes):
                    if counter is not None:row.last_counter=counter
                    else:row.recovery_hashes.remove(recovered)
                    if not row.enabled:
                        codes=[secrets.token_urlsafe(18) for _ in range(10)];row.recovery_hashes=[recovery_hash(c) for c in codes];row.enabled=True;row.encrypted_secret=token
                    row.save();request.session.cycle_key();mark_verified(request.session,request.user.pk);audit(None,request.user,'mfa_verified')
                    if not codes:return redirect('dashboard')
                else:error='Invalid or previously used verification code.'
    return render(request,'governance/mfa.html',{'error':error,'codes':codes})
