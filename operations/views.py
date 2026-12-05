from django import forms
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import HttpResponse
from django.shortcuts import render,redirect,get_object_or_404
from django.views.decorators.http import require_POST
from django.utils import timezone
from django.db import transaction
from dam.views import selected,context
from dam.models import Organisation,ReportJob,ReportSchedule
from dam.services import audit
from .report_jobs import can_report,enqueue,SECTIONS
import hashlib,hmac

class JobForm(forms.Form):
    section=forms.ChoiceField(choices=[(x,x.title()) for x in SECTIONS])
    format=forms.ChoiceField(choices=[('xlsx','Excel'),('pdf','PDF')])
    days=forms.IntegerField(min_value=1,max_value=365,initial=7)
    cadence=forms.ChoiceField(choices=[('once','One time'),('1','Daily'),('7','Weekly')])


def scope(request):
    org,_=selected(request)
    if not org or not can_report(request.user,org): raise PermissionDenied
    return org

@login_required
def reports(request):
    org=scope(request);form=JobForm(request.POST or None)
    if request.method=='POST' and form.is_valid():
        d=form.cleaned_data
        try:
            if d['cadence']=='once': enqueue(org,request.user,d['section'],d['format'],d['days'])
            else:
                with transaction.atomic():
                    Organisation.objects.select_for_update().get(pk=org.pk)
                    if ReportSchedule.objects.filter(organisation=org,owner=request.user,enabled=True).count()>=10: raise ValueError('Maximum 10 active schedules per user and organisation')
                    s=ReportSchedule.objects.create(organisation=org,owner=request.user,section=d['section'],format=d['format'],lookback_days=d['days'],interval_days=int(d['cadence']))
                    audit(org,request.user,'report_schedule_created',s.pk)
            return redirect('report_jobs')
        except ValueError as e: form.add_error(None,str(e))
        except PermissionError: raise PermissionDenied
    jobs=ReportJob.objects.filter(organisation=org,owner=request.user).defer('artifact').order_by('-created_at')
    schedules=ReportSchedule.objects.filter(organisation=org,owner=request.user,enabled=True).order_by('next_run')
    response=render(request,'operations/reports.html',context(request,form=form,page=Paginator(jobs,30).get_page(request.GET.get('page')),schedules=schedules))
    response['Cache-Control']='no-store';return response

@login_required
@require_POST
def disable(request,pk):
    org=scope(request);s=get_object_or_404(ReportSchedule,pk=pk,organisation=org,owner=request.user)
    s.enabled=False;s.save(update_fields=['enabled']);audit(org,request.user,'report_schedule_disabled',pk);return redirect('report_jobs')

@login_required
def download(request,public_id):
    org=scope(request);job=get_object_or_404(ReportJob,public_id=public_id,organisation=org,owner=request.user,state='ready',expires_at__gt=timezone.now())
    data=bytes(job.artifact or b'')
    if not data or not hmac.compare_digest(hashlib.sha256(data).hexdigest(),job.digest): return HttpResponse('Report integrity check failed',status=409)
    audit(org,request.user,'report_downloaded',job.public_id)
    res=HttpResponse(data,content_type='application/pdf' if job.format=='pdf' else 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    res['Content-Disposition']=f'attachment; filename="datamanone-{job.public_id}.{job.format}"';res['Cache-Control']='private, no-store';return res
