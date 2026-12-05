from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse, HttpResponseBadRequest
from dam.views import selected, filtered, CONFIG, context, allowed
from dam.services import audit
from django.shortcuts import render
from .reports import xlsx,pdf
from .protection import protection_sql
from django import forms
import json

@login_required
def export(request,section,fmt):
    if section not in ('activity','sessions','alerts','incidents','findings','classification','compliance','audit') or fmt not in ('xlsx','pdf'): raise PermissionDenied
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'): raise PermissionDenied
    cols=CONFIG[section][3]; limit=10000 if fmt=='xlsx' else 500
    try:
        page=int(request.GET.get('page','1'))
        if not 1<=page<=1000000:raise ValueError
    except ValueError:return HttpResponseBadRequest('Invalid export page')
    start=(page-1)*limit
    rows=([getattr(o,c) for c in cols] for o in filtered(request,section,org)[start:start+limit].iterator())
    data=xlsx(cols,rows) if fmt=='xlsx' else pdf(cols,rows,f'DataManOne | {section} | page {page} (up to {limit} records)')
    audit(org,request.user,'report_export',f'{section}:{fmt}')
    response=HttpResponse(data,content_type='application/pdf' if fmt=='pdf' else 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    response['Content-Disposition']=f'attachment; filename="datamanone-{section}-page-{page}.{fmt}"';response['Cache-Control']='no-store';return response

class ProtectionForm(forms.Form):
    source_schema=forms.CharField(max_length=63,initial='public')
    source_table=forms.CharField(max_length=63)
    protected_schema=forms.CharField(max_length=63,initial='dmo_protected')
    view_name=forms.CharField(max_length=63)
    reader_role=forms.CharField(max_length=63,help_text='New dedicated login role, not table owner; provision independently.')
    columns=forms.CharField(widget=forms.Textarea,help_text='JSON mapping of column names to pass, redact or null.')

@login_required
def protection(request):
    org=allowed(request,admin=True); form=ProtectionForm(request.POST or None); result=None
    if request.method=='POST' and form.is_valid():
        try:
            args=dict(form.cleaned_data);args['columns']=json.loads(args['columns']);result=protection_sql(**args)
            audit(org,request.user,'protection_plan_generated',args['source_table'])
        except (ValueError,TypeError): form.add_error('columns','Invalid identifiers or masking rules.')
    return render(request,'dam/protection.html',context(request,form=form,result=result))

from django.views.decorators.http import require_POST
from django.http import JsonResponse
@login_required
@require_POST
def gateway(request,query_id):
    from .query_gateway import configured_queries,authorize,execute
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    from django.core.exceptions import RequestDataTooBig
    from engine.strict_json import decode
    try:
        if request.content_type!='application/json':raise ValueError('Invalid media type')
        params=decode(request.body,max_bytes=16384,max_depth=4,max_nodes=256)
        entry=authorize(configured_queries(),query_id,org.pk,role,params)
    except RequestDataTooBig:
        return JsonResponse({'error':'Payload too large'},status=413)
    except PermissionError:
        audit(org,request.user,'gateway_denied',query_id);return JsonResponse({'error':'Query not permitted'},status=403)
    except (ValueError,TypeError,OSError):return JsonResponse({'error':'Invalid query parameters or configuration'},status=400)
    audit(org,request.user,'gateway_attempt',query_id)
    try:result=execute(entry,params,role=role)
    except Exception:
        audit(org,request.user,'gateway_failed',query_id);return JsonResponse({'error':'Query failed'},status=502)
    audit(org,request.user,'gateway_completed',query_id)
    response=JsonResponse(result);response['Cache-Control']='no-store';return response
