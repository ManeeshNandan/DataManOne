from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.shortcuts import render,redirect,get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST
from dam.models import Asset,MetadataSnapshot,AccessReview,InvestigationNote,Incident,Alert,PolicyRevision,Agent,Finding
from dam.views import selected,allowed,context
from dam.services import audit
from .services import decide

class AccessForm(forms.ModelForm):
    class Meta:
        model=AccessReview
        fields=('asset','account','requested_access','justification','expires_at')
        widgets={'expires_at':forms.DateTimeInput(attrs={'type':'datetime-local'},format='%Y-%m-%dT%H:%M')}
    def clean_expires_at(self):
        value=self.cleaned_data['expires_at']
        if value<=timezone.now(): raise forms.ValidationError('Choose a future expiry.')
        return value

@login_required
def access_reviews(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'): raise PermissionDenied
    form=AccessForm(request.POST or None);form.fields['asset'].queryset=Asset.objects.filter(organisation=org,active=True)
    if request.method=='POST':
        allowed(request)
        if form.is_valid():
            row=form.save(commit=False);row.requested_by=request.user;row.save();audit(org,request.user,'access_review_requested',row.pk);return redirect('access_reviews')
    page=Paginator(AccessReview.objects.filter(asset__organisation=org).select_related('asset','requested_by','reviewed_by').order_by('-pk'),50).get_page(request.GET.get('page'))
    return render(request,'governance/access.html',context(request,form=form,page=page))

@login_required
@require_POST
def access_decision(request,pk):
    org=allowed(request,admin=True); choice=request.POST.get('decision')
    if choice not in ('approve','reject'):raise PermissionDenied
    decide(org,pk,request.user,choice=='approve',request.POST.get('note','')[:4000]);return redirect('access_reviews')

@login_required
def snapshots(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'): raise PermissionDenied
    qs=MetadataSnapshot.objects.filter(asset__organisation=org).select_related('asset').defer('records','changes').order_by('-captured_at','-pk')
    kind=request.GET.get('kind','');
    if kind:qs=qs.filter(kind=kind)
    page=Paginator(qs,50).get_page(request.GET.get('page'))
    return render(request,'governance/snapshots.html',context(request,page=page,kind=kind))

@login_required
def snapshot_detail(request,pk):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    row=get_object_or_404(MetadataSnapshot,pk=pk,asset__organisation=org)
    return render(request,'governance/snapshot.html',context(request,snapshot=row,records=Paginator(row.records,100).get_page(request.GET.get('page'))))

@login_required
def investigation(request,pk):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    case=get_object_or_404(Incident,pk=pk,organisation=org)
    Form=forms.modelform_factory(InvestigationNote,fields=['note','evidence_reference'])
    form=Form(request.POST or None)
    if request.method=='POST':
        allowed(request)
        if form.is_valid():
            note=form.save(commit=False);note.incident=case;note.author=request.user.get_username();note.save();audit(org,request.user,'investigation_note',case.pk);return redirect('investigation',pk=pk)
    timeline=[]
    if case.alert_id and case.alert.asset.organisation_id==org.pk and case.alert.event_id:
        from dam.models import Event
        from datetime import timedelta
        source=case.alert.event
        timeline=Event.objects.filter(asset=source.asset,db_user=source.db_user,database=source.database,occurred_at__range=(source.occurred_at-timedelta(minutes=30),source.occurred_at+timedelta(minutes=30))).order_by('occurred_at')[:200]
    return render(request,'governance/investigation.html',context(request,case=case,form=form,notes=case.investigationnote_set.order_by('-pk')[:100],timeline=timeline))

@login_required
def revision_detail(request,pk):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    row=get_object_or_404(PolicyRevision,pk=pk,organisation=org,policy__organisation=org)
    return render(request,'governance/revision.html',context(request,revision=row))

@login_required
def health(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    from datetime import timedelta
    from dam.models import Delivery,Event
    from django.db.models import Count
    cutoff=timezone.now()-timedelta(minutes=5)
    agents=Agent.objects.filter(asset__organisation=org,active=True,asset__active=True)
    stats=[('Active collectors',agents.count()),('Recently seen collectors',agents.filter(last_seen__gte=cutoff).count()),('Pending deliveries',Delivery.objects.filter(event__asset__organisation=org,delivered_at__isnull=True).count()),('Stored events',Event.objects.filter(asset__organisation=org).count())]
    findings=Finding.objects.filter(asset__organisation=org,state='open').values('severity').annotate(total=Count('pk')).order_by('severity')
    return render(request,'governance/health.html',context(request,stats=stats,findings=findings))

@login_required
def mirror(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    text=request.GET.get('q','')[:128];rows=[];error=''
    try:
        from enterprise.search import search
        rows=search(org.pk,text)
    except Exception:error='Mirror unavailable or not configured. Use the authoritative activity explorer.'
    return render(request,'governance/mirror.html',context(request,rows=rows,q=text,error=error))

@login_required
@require_POST
def rotate_agent(request,pk):
    from dam.services import issue_token, lock_collector_rows
    from django.db import transaction
    org=allowed(request,admin=True)
    with transaction.atomic():
        agent=lock_collector_rows(get_object_or_404(Agent,pk=pk,asset__organisation=org,active=True,asset__active=True))
        if agent.asset.organisation_id!=org.pk or not agent.active or not agent.asset.active:raise PermissionDenied('Collector unavailable')
        token,agent.token_hash=issue_token();agent.save(update_fields=['token_hash']);audit(org,request.user,'collector_token_rotated',agent.public_id)
    response=render(request,'dam/token.html',context(request,token=token,agent=agent));response['Cache-Control']='no-store';return response

@login_required
@require_POST
def collector_lifecycle(request,public_id):
    from django.db import transaction
    from dam.services import issue_token, lock_collector_rows
    org=allowed(request,admin=True)
    action=request.POST.get('action')
    if action not in ('suspend','resume'):raise PermissionDenied('Invalid collector action')
    with transaction.atomic():
        agent=lock_collector_rows(get_object_or_404(Agent,public_id=public_id,asset__organisation=org))
        if agent.asset.organisation_id!=org.pk:raise PermissionDenied('Collector unavailable')
        if action=='resume' and not agent.asset.active:raise PermissionDenied('Asset disabled')
        active=action=='resume'
        if agent.active==active:return redirect('listing',section='agents')
        token,agent.token_hash=issue_token()
        agent.active=active
        fields=['active','token_hash']
        if active:
            # A resumed collector must prove connectivity with its new credential.
            agent.last_seen=None;fields.append('last_seen')
        agent.save(update_fields=fields)
        audit(org,request.user,'collector_resumed' if active else 'collector_suspended',agent.public_id)
    if not active:return redirect('listing',section='agents')
    response=render(request,'dam/token.html',context(request,token=token,agent=agent));response['Cache-Control']='no-store';return response

@login_required
@require_POST
def restore_revision(request,pk):
    import ipaddress
    from django.db import transaction
    from dam.models import Policy
    from .services import revision as record_revision
    from .logic import fingerprint
    org=allowed(request,admin=True)
    with transaction.atomic():
        row=get_object_or_404(PolicyRevision,pk=pk,organisation=org,policy__organisation=org)
        if fingerprint(row.configuration)!=row.digest:raise PermissionDenied('Revision integrity check failed')
        policy=Policy.objects.select_for_update().get(pk=row.policy_id,organisation=org)
        fields=['name','enabled','operation','object_pattern','user_pattern','status','min_rows','outside_hours','allowed_cidr','severity']
        if set(row.configuration)!=set(fields):raise PermissionDenied('Revision schema mismatch')
        for name in fields:setattr(policy,name,row.configuration[name])
        try:
            policy.full_clean()
            if policy.allowed_cidr:ipaddress.ip_network(policy.allowed_cidr,strict=False)
            if not any([policy.operation,policy.object_pattern,policy.user_pattern,policy.status,policy.min_rows is not None,policy.outside_hours,policy.allowed_cidr]):raise ValueError('Empty policy')
        except (ValueError,forms.ValidationError):raise PermissionDenied('Stored policy no longer validates')
        policy.save();record_revision(policy,request.user);audit(org,request.user,'policy_restore',pk)
    return redirect('listing',section='policies')


@login_required
def lineage(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    from .lineage import graph
    assets=Asset.objects.filter(organisation=org,active=True)
    snapshots=MetadataSnapshot.objects.filter(asset__organisation=org,kind__in=('dependencies','column_dependencies')).order_by('-captured_at')
    selected_snapshot=None;result={'nodes':[],'edges':[]};error=''
    if request.GET.get('snapshot'):
        from engine.identifiers import positive_pk
        try: pk=positive_pk(request.GET['snapshot'])
        except ValueError: raise PermissionDenied('Invalid snapshot identifier')
        selected_snapshot=get_object_or_404(snapshots,pk=pk)
        if not selected_snapshot.complete:error='Incomplete snapshot; dependency graph may omit objects.'
        try:result=graph(selected_snapshot.records,request.GET.get('root') or None)
        except ValueError:error='Invalid or oversized graph.'
    return render(request,'governance/lineage.html',context(request,snapshots=snapshots.defer('records','changes')[:100],selected_snapshot=selected_snapshot,graph=result,error=error))

@login_required
def assistant(request):
    org,role=selected(request)
    if not org or role not in ('admin','analyst','auditor'):raise PermissionDenied
    from .natural import parse
    from dam.models import Event
    from datetime import timedelta
    from django.db.models import Count
    text=request.GET.get('q','');rows=[];summary=[];error=''
    if text:
        try:
            filters=parse(text);hours=filters.pop('hours',24)
            qs=Event.objects.filter(asset__organisation=org,occurred_at__gte=timezone.now()-timedelta(hours=hours),**filters)
            summary=list(qs.values('operation').annotate(total=Count('pk')).order_by('-total')[:20])
            rows=qs.select_related('asset').order_by('-occurred_at','-pk')[:100]
        except ValueError as exc:error=str(exc)
    return render(request,'governance/assistant.html',context(request,rows=rows,summary=summary,q=text,error=error))
