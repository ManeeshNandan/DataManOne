import os,json,uuid
from datetime import timedelta
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_http_methods
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.core.exceptions import PermissionDenied
from django.db.models import Count,Max
from django.shortcuts import render,redirect,get_object_or_404
from django.contrib import messages
from django.utils import timezone
from dam.views import context,selected
from dam.models import Asset,Event
from dam.services import audit
from governance.auth import allowed_attempt
from governance.local_ai import translate,validate,decode
from governance.model_lifecycle import reset

@login_required
@never_cache
@require_http_methods(['GET','POST'])
@sensitive_post_parameters('question','filters')
def local_assistant(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'): raise PermissionDenied
    enabled=os.getenv('DMO_LOCAL_AI')=='1'
    error=''; proposal=''; rows=[]; ran=False
    if request.method=='POST':
        try:
            if not enabled: raise ValueError('Local AI is disabled')
            if request.POST.get('action')=='translate':
                if not allowed_attempt('local_ai:'+str(request.user.pk),limit=5): raise ValueError('Rate limit exceeded')
                filters=translate(request.POST.get('question',''),os.getenv('DMO_AI_URL','http://127.0.0.1:11434'),os.environ['DMO_AI_MODEL'])
                proposal=json.dumps(filters,sort_keys=True)
            elif request.POST.get('action')=='search':
                if not allowed_attempt('local_ai_search:'+str(request.user.pk),limit=20): raise ValueError('Rate limit exceeded')
                raw=request.POST.get('filters','')
                if len(raw)>2048: raise ValueError('Invalid filter document')
                filters=validate(decode(raw));proposal=json.dumps(filters,sort_keys=True);hours=filters.pop('hours')
                rows=list(Event.objects.filter(asset__organisation=org,occurred_at__gte=timezone.now()-timedelta(hours=hours),**filters).select_related('asset').order_by('-occurred_at','-pk')[:100]);ran=True
                audit(org,request.user,'local_ai_metadata_search')
            else: raise ValueError('Unknown action')
        except (ValueError,KeyError,TypeError,OSError,UnicodeError): error='Request rejected or local model unavailable. Review configuration and use the deterministic assistant if needed.'
    return render(request,'governance/local_ai.html',context(request,enabled=enabled,proposal=proposal,rows=rows,ran=ran,error=error))

@login_required
@never_cache
@require_http_methods(['GET','POST'])
def models(request):
    org,role=selected(request)
    if not org or role!='admin': raise PermissionDenied
    if request.method=='POST':
        try: asset_id=uuid.UUID(request.POST.get('asset',''))
        except (ValueError,AttributeError): raise PermissionDenied
        asset=get_object_or_404(Asset,organisation=org,public_id=asset_id)
        if request.POST.get('confirm')!='RESET': raise PermissionDenied
        count=reset(org,request.user,asset.public_id)
        messages.success(request,f'Reset {count} model streams; historical audit events were retained.')
        return redirect('model_lifecycle')
    assets=Asset.objects.filter(organisation=org).annotate(streams=Count('onlinebaseline'),latest=Max('onlinebaseline__updated_at')).order_by('name')
    return render(request,'governance/models.html',context(request,assets=assets))
