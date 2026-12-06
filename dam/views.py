import json, csv, ipaddress
from datetime import timedelta
from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, RequestDataTooBig
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.http import JsonResponse, HttpResponse, HttpResponseBadRequest, StreamingHttpResponse
from django.shortcuts import render, redirect, get_object_or_404
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from .models import *
from .services import audit, issue_token, authenticate_agent, ingest, inventory, seed_policies, heartbeat, CollectorUnauthorized
from addons.builtin import REGISTRY

NAV=[('assets','Database assets'),('agents','Collectors'),('activity','Activity explorer'),('sessions','Session history'),('policies','Security policies'),('alerts','Threat alerts'),('incidents','Incidents'),('classification','Sensitive data'),('findings','Posture findings'),('compliance','Compliance'),('addons','Add-ons'),('audit','Audit trail'),('members','Access management'),('deliveries','Delivery queue'),('honeytokens','Honeytokens'),('revisions','Policy history'),('settings','Settings')]

def orgs(user):
    return Organisation.objects.all() if user.is_superuser else Organisation.objects.filter(membership__user=user)

def selected(request):
    choices=orgs(request.user).order_by('name')
    org=choices.filter(pk=request.session.get('org_id')).first() or choices.first()
    if org is None: return None,'none'
    role='admin' if request.user.is_superuser else Membership.objects.get(organisation=org,user=request.user).role
    return org,role

def context(request, **data):
    org,role=selected(request)
    return {'org':org,'role':role,'orgs':orgs(request.user),'nav':NAV if role in ('admin','analyst','auditor') else [],**data}

def allowed(request, admin=False):
    org,role=selected(request)
    if not org or role not in (('admin',) if admin else ('admin','analyst')): raise PermissionDenied
    return org

@login_required
@require_POST
def switch(request):
    from engine.identifiers import positive_pk
    try: pk=positive_pk(request.POST.get('org',''))
    except ValueError: return HttpResponseBadRequest('Invalid organisation')
    org=get_object_or_404(orgs(request.user),pk=pk)
    request.session['org_id']=org.pk
    return redirect('dashboard')

@login_required
def dashboard(request):
    org,role=selected(request)
    if not org: return render(request,'dam/dashboard.html',context(request))
    assets=Asset.objects.filter(organisation=org)
    events=Event.objects.filter(asset__organisation=org)
    alerts=Alert.objects.filter(asset__organisation=org)
    since=timezone.now()-timedelta(hours=24)
    stats=[('Active assets',assets.filter(active=True).count()),('Events / 24h',events.filter(occurred_at__gte=since).count()),('Open alerts',alerts.exclude(state='resolved').count()),('Critical alerts',alerts.filter(severity='critical').exclude(state='resolved').count())]
    ops=list(events.filter(occurred_at__gte=since).values('operation').annotate(n=Count('pk')).order_by('-n')[:10]); peak=max([x['n'] for x in ops] or [1]); ops=[{**x,'pct':round(x['n']*100/peak)} for x in ops]
    return render(request,'dam/dashboard.html',context(request,stats=stats,operations=ops,recent=alerts[:10] if role!='viewer' else [],online=Agent.objects.filter(asset__organisation=org,active=True,asset__active=True,last_seen__gte=timezone.now()-timedelta(minutes=5)).count()))

# Explicit forms and column allowlists: no tenant or token-hash fields in public forms.
CONFIG={
 'assets':(Asset,'organisation',['name','engine','host','port','environment','active'],['name','engine','host','port','environment','active'],'admin'),
 'agents':(Agent,'asset__organisation',['asset','name','active'],['name','asset','active','last_seen'],'admin'),
 'activity':(Event,'asset__organisation',[],['occurred_at','asset','database','db_user','operation','object_name','rows','status','risk'],'read'),
 'sessions':(Event,'asset__organisation',[],['occurred_at','asset','db_user','app','client_ip','session','operation','status'],'read'),
 'policies':(Policy,'organisation',['name','enabled','operation','object_pattern','user_pattern','status','min_rows','outside_hours','allowed_cidr','severity'],['name','operation','severity','enabled','min_rows'],'admin'),
 'alerts':(Alert,'asset__organisation',['state'],['created_at','asset','title','severity','state'],'analyst'),
 'incidents':(Incident,'organisation',['alert','title','severity','state','owner','notes'],['title','severity','state','owner','updated_at'],'analyst'),
 'classification':(Classification,'asset__organisation',['category','reviewed'],['asset','database','table','column','category','reviewed'],'analyst'),
 'findings':(Finding,'asset__organisation',['state'],['asset','title','severity','evidence','state','updated_at'],'analyst'),
 'compliance':(Control,'organisation',['framework','reference','title','status','evidence','owner'],['framework','reference','title','status','owner'],'analyst'),
 'audit':(AuditEntry,'organisation',[],['created_at','actor','action','target'],'read'),
 'members':(Membership,'organisation',['user','role'],['user','role'],'admin'),
 'deliveries':(Delivery,'event__asset__organisation',[],['event','sink','attempts','next_attempt','delivered_at'],'read'),
 'honeytokens':(Honeytoken,'asset__organisation',['asset','database','object_name','enabled'],['asset','database','object_name','enabled'],'admin'),
 'revisions':(PolicyRevision,'organisation',[],['policy','actor','digest','created_at'],'read'),
 'settings':(Organisation,'pk',['name','retention_days','alert_email','legal_hold'],['name','retention_days','alert_email','legal_hold'],'admin'),
}
CREATABLE={'assets','agents','policies','incidents','compliance','members','honeytokens'}

def qs_for(section,org):
    model,scope,*_=CONFIG[section]
    qs=model.objects.filter(**{scope:org.pk if scope=='pk' else org})
    if section in ('activity','sessions','alerts','classification','findings','agents'): qs=qs.select_related('asset')
    if section=='sessions': qs=qs.filter(operation__in=['LOGIN','LOGOUT'])
    if section=='members': qs=qs.select_related('user')
    if section=='deliveries': qs=qs.select_related('event')
    return qs.order_by(*(['-occurred_at','-pk'] if section in ('activity','sessions') else ['-pk']))

def filtered(request,section,org):
    qs=qs_for(section,org)
    q=request.GET.get('q','').strip()[:128]
    search={'activity':['db_user','database','operation','object_name','asset__name'],'sessions':['db_user','database','app','session','asset__name'],'alerts':['title','severity','state'],'assets':['name','engine','host'],'agents':['name','asset__name'],'policies':['name','operation'],'incidents':['title','owner','state'],'classification':['table','column','category'],'findings':['title','severity'],'compliance':['framework','title','reference'],'audit':['actor','action'],'members':['user__username']}.get(section,[])
    if q and search:
        expr=Q()
        for field in search: expr |= Q(**{field+'__icontains':q})
        qs=qs.filter(expr)
    if section=='agents':
        from operations.fleet import filter_state
        try: qs=filter_state(qs,request.GET.get('state',''),timezone.now())
        except ValueError: raise PermissionDenied('Invalid collector state') from None
    if section in ('activity','sessions'):
        from django.utils.dateparse import parse_date
        for field,lookup in [('from','occurred_at__date__gte'),('to','occurred_at__date__lte')]:
            raw=request.GET.get(field,'')
            if raw:
                try: day=parse_date(raw)
                except ValueError: day=None
                if not day: raise PermissionDenied('Invalid date filter')
                qs=qs.filter(**{lookup:day})
    return qs

@login_required
def listing(request,section):
    import os
    if section=='activity' and os.getenv('DMO_ACTIVITY_SEARCH_BACKEND')=='clickhouse' and request.GET.get('backend')!='postgresql':
        from governance.views import mirror
        return mirror(request)
    if section not in CONFIG: raise PermissionDenied
    org,role=selected(request)
    if not org: return redirect('dashboard')
    if role not in ('admin','analyst','auditor'): raise PermissionDenied
    model,scope,fields,columns,required=CONFIG[section]
    can_edit=bool(fields) and (role=='admin' or role=='analyst' and required=='analyst')
    page=Paginator(filtered(request,section,org),50).get_page(request.GET.get('page'))
    rows=[{'id':obj.pk,'values':[getattr(obj,c) for c in columns]} for obj in page.object_list]
    labels=[model._meta.get_field(c).verbose_name.title() for c in columns]
    if section=='agents':
        from operations.fleet import collector_state
        now=timezone.now();labels.append('Fleet status')
        for row,obj in zip(rows,page.object_list):
            row.update(public_id=obj.public_id,active=obj.active,asset_active=obj.asset.active)
            row['values'].append(collector_state(obj.active,obj.asset.active,obj.last_seen,now))
    return render(request,'dam/list.html',context(request,section=section,title=dict(NAV).get(section,section),columns=labels,rows=rows,state=request.GET.get('state',''),page=page,can_edit=can_edit,can_create=can_edit and section in CREATABLE and (section!='members' or request.user.is_superuser),q=request.GET.get('q','')))

@login_required
def edit(request,section,pk=None):
    if section not in CONFIG: raise PermissionDenied
    model,scope,fields,columns,required=CONFIG[section]
    if not fields or (pk is None and section not in CREATABLE): raise PermissionDenied
    org=allowed(request,admin=required=='admin')
    obj=get_object_or_404(qs_for(section,org),pk=pk) if pk else model()
    if scope=='organisation': obj.organisation=org
    # Prevent moving an enrolled agent to another asset, including within a tenant.
    fields=[f for f in fields if not (section=='agents' and pk and f in ('asset','active'))]
    Form=forms.modelform_factory(model,fields=fields)
    form=Form(request.POST or None,instance=obj)
    if 'asset' in form.fields: form.fields['asset'].queryset=Asset.objects.filter(organisation=org,active=True)
    if 'alert' in form.fields: form.fields['alert'].queryset=Alert.objects.filter(asset__organisation=org)
    if 'user' in form.fields:
        # Adding global users is reserved for platform superusers; others may only edit existing members.
        if not request.user.is_superuser and not pk: raise PermissionDenied
        if pk:
            form.fields['user'].queryset=form.fields['user'].queryset.filter(pk=obj.user_id)
            form.fields['user'].disabled=True
    if request.method=='POST' and form.is_valid():
        if section=='policies':
            if obj.allowed_cidr:
                try: ipaddress.ip_network(obj.allowed_cidr,strict=False)
                except ValueError: form.add_error('allowed_cidr','Invalid CIDR')
            if obj.min_rows is not None and obj.min_rows<0: form.add_error('min_rows','Must be nonnegative')
            if not any([obj.operation,obj.object_pattern,obj.user_pattern,obj.status,obj.min_rows is not None,obj.outside_hours,obj.allowed_cidr]): form.add_error(None,'Specify at least one condition.')
            obj.operation=obj.operation.strip().upper()
        if not form.errors:
            token=None
            if section=='agents' and pk is None: token,obj.token_hash=issue_token()
            try:
                with transaction.atomic():
                    if section=='agents' and pk:
                        # Never overwrite credentials, asset binding or last_seen from a stale form.
                        obj.save(update_fields=['name'])
                    else:
                        obj.save()
                    if section=='policies':
                        from governance.services import revision
                        revision(obj,request.user)
                    audit(org,request.user,'create' if pk is None else 'update',f'{section}:{obj.pk}')
            except IntegrityError:
                form.add_error(None,'The change conflicts with an existing record or database constraint.')
            else:
                if token:
                    response=render(request,'dam/token.html',context(request,token=token,agent=obj)); response['Cache-Control']='no-store'; return response
                return redirect('listing',section=section)
    return render(request,'dam/form.html',context(request,title=f'{"Edit" if pk else "New"} {dict(NAV).get(section,section)}',form=form,section=section))

@login_required
@require_POST
def defaults(request):
    org=allowed(request,admin=True); seed_policies(org); audit(org,request.user,'seed_policies'); return redirect('listing',section='policies')

@login_required
def addons(request):
    org,role=selected(request)
    if not org: return redirect('dashboard')
    if role not in ('admin','analyst','auditor'): raise PermissionDenied
    from enterprise.sdk import plugins
    registry={**REGISTRY,'auto_triage':'Generate investigation cases from critical alerts (scheduled command, opt-in)',**{'plugin:'+k:'Installed detector: '+k for k in plugins()}}
    if request.method=='POST':
        allowed(request,admin=True)
        key=request.POST.get('key')
        if key not in registry: return HttpResponseBadRequest('Invalid add-on')
        AddonSetting.objects.update_or_create(organisation=org,key=key,defaults={'enabled':request.POST.get('enabled')=='1'})
        audit(org,request.user,'addon_change',key); return redirect('addons')
    states=dict(AddonSetting.objects.filter(organisation=org).values_list('key','enabled'))
    return render(request,'dam/addons.html',context(request,items=[(k,v,states.get(k,k not in ('seasonal_volume','adaptive_volume','online_volume','auto_triage'))) for k,v in registry.items()]))

@login_required
def report(request,section):
    if section not in ('activity','sessions','alerts','incidents','findings','classification','compliance','audit'): raise PermissionDenied
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'): raise PermissionDenied
    columns=CONFIG[section][3]
    class Echo:
        def write(self,value):return value
    def safe(x):
        s='' if x is None else str(x)
        return "'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\t','\r','\n')) else s
    query=filtered(request,section,org)
    from django.db.models import Max
    upper=query.aggregate(upper=Max('pk'))['upper'] or 0
    def stream():
        writer=csv.writer(Echo());yield writer.writerow(columns)
        for obj in query.filter(pk__lte=upper).iterator(chunk_size=1000):yield writer.writerow([safe(getattr(obj,c)) for c in columns])
    audit(org,request.user,'report_export',section)
    response=StreamingHttpResponse(stream(),content_type='text/csv');response['Content-Disposition']=f'attachment; filename="datamanone-{section}.csv"';response['Cache-Control']='no-store';return response

@csrf_exempt
@require_POST
def collector(request,kind):
    if kind not in ('events','inventory','heartbeat','snapshot'): return JsonResponse({'error':'Unknown endpoint'},status=404)
    agent=authenticate_agent(request)
    if agent is None: return JsonResponse({'error':'Unauthorized'},status=401)
    try:
        if request.content_type!='application/json': raise ValueError('Use application/json')
        body=request.body
        if len(body)>2*1024*1024: return JsonResponse({'error':'Payload too large'},status=413)
        from engine.strict_json import decode
        data=decode(body)
        if kind=='events':
            if not isinstance(data,list) or not 1<=len(data)<=500: raise ValueError('Expected 1–500 events')
            result=ingest(agent,data)
        elif kind=='inventory': result=inventory(agent,data)
        elif kind=='snapshot':
            from governance.services import capture
            result=capture(agent,data)
        else:
            if data != {}: raise ValueError('Heartbeat requires an empty object')
            result=heartbeat(agent)
    except CollectorUnauthorized: return JsonResponse({'error':'Unauthorized'},status=401)
    except RequestDataTooBig: return JsonResponse({'error':'Payload too large'},status=413)
    except (ValueError,KeyError,TypeError,OverflowError): return JsonResponse({'error':'Invalid event or inventory payload'},status=400)
    return JsonResponse(result)

@login_required
def simulator(request):
    org=allowed(request)
    result=None
    class SimulationForm(forms.Form):
        operation=forms.CharField(max_length=32,initial='SELECT')
        object_name=forms.CharField(max_length=255,required=False)
        db_user=forms.CharField(max_length=128,required=False)
        rows=forms.IntegerField(min_value=0,required=False)
        client_ip=forms.GenericIPAddressField(required=False)
    form=SimulationForm(request.POST or None)
    if request.method=='POST' and form.is_valid():
        from engine.rules import matches
        event={**form.cleaned_data,'occurred_at':timezone.now(),'status':'unknown'}
        result=[p for p in Policy.objects.filter(organisation=org,enabled=True) if matches(event,vars(p))]
    return render(request,'dam/simulator.html',context(request,form=form,result=result))
