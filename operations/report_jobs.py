"""Database-backed report queue. Lease fencing prevents stale workers publishing results."""
import hashlib, uuid
from datetime import timedelta
from django.db import transaction, connection
from django.contrib.auth import get_user_model
from django.db.models import Q
from django.utils import timezone
from dam.models import Organisation, Membership, ReportJob, ReportSchedule
from dam.views import CONFIG, qs_for
from dam.services import audit
from .report_files import generate, MAX_ROWS

SECTIONS = ('activity','sessions','alerts','incidents','findings','classification','compliance','audit')
DATE_FIELDS = {'activity':'occurred_at','sessions':'occurred_at','alerts':'created_at','incidents':'updated_at','findings':'updated_at','classification':'updated_at','audit':'created_at'}
ROLES = ('admin','analyst','auditor')


def can_report(user, org):
    current=get_user_model().objects.filter(pk=user.pk,is_active=True).values('is_superuser').first()
    return current is not None and (current['is_superuser'] or Membership.objects.filter(organisation=org,user_id=user.pk,role__in=ROLES).exists())


def enqueue(org, owner, section, fmt, days, *, schedule=None, end=None):
    if section not in SECTIONS or fmt not in MAX_ROWS or type(days) is not int or not 1 <= days <= 365:
        raise ValueError('Invalid report scope')
    if not can_report(owner,org): raise PermissionError('Report permission required')
    end = end or timezone.now()
    with transaction.atomic():
        Organisation.objects.select_for_update().get(pk=org.pk)
        # Protect infrastructure from unbounded queued or stored report artifacts.
        if ReportJob.objects.filter(organisation=org,state__in=['queued','running']).count() >= 25:
            raise ValueError('Organisation report queue is full')
        if ReportJob.objects.filter(organisation=org,state__in=['queued','running','ready']).count() >= 100:
            raise ValueError('Organisation report storage quota reached')
        if ReportJob.objects.filter(organisation=org,owner=owner,state__in=['queued','running','ready']).count() >= 30:
            raise ValueError('Report quota reached; expire existing reports or wait for retention')
        job=ReportJob.objects.create(organisation=org,owner=owner,section=section,format=fmt,start=end-timedelta(days=days),end=end,schedule=schedule)
        audit(org,owner,'report_queued',job.public_id)
        return job


def schedule_due(limit=20):
    now=timezone.now(); queued=0
    for pk in ReportSchedule.objects.filter(enabled=True,next_run__lte=now).order_by('next_run').values_list('pk',flat=True)[:limit]:
        with transaction.atomic():
            s=ReportSchedule.objects.select_for_update().select_related('organisation','owner').filter(pk=pk,enabled=True,next_run__lte=now).first()
            if not s: continue
            if not can_report(s.owner,s.organisation):
                s.enabled=False;s.save(update_fields=['enabled']);continue
            # Do not replay every missed period after downtime. Next run is measured from now.
            if not ReportJob.objects.filter(schedule=s,state__in=['queued','running']).exists():
                try: enqueue(s.organisation,s.owner,s.section,s.format,s.lookback_days,schedule=s,end=now);queued+=1
                except ValueError: pass
            s.next_run=now+timedelta(days=s.interval_days);s.save(update_fields=['next_run'])
    return queued


def process_one():
    if connection.in_atomic_block:
        raise RuntimeError('Report worker requires an outermost transaction boundary')
    now=timezone.now(); eligible=Q(state='queued')|Q(state='running',lease_until__lte=now)
    pk=ReportJob.objects.filter(eligible).order_by('created_at','pk').values_list('pk',flat=True).first()
    if pk is None: return False
    lease=uuid.uuid4()
    if not ReportJob.objects.filter(pk=pk).filter(eligible).update(state='running',lease=lease,lease_until=now+timedelta(minutes=30),updated_at=now): return False
    job=ReportJob.objects.select_related('organisation','owner').defer('artifact').get(pk=pk)
    fenced=ReportJob.objects.filter(pk=pk,lease=lease,state='running')
    try:
        if not can_report(job.owner,job.organisation): raise PermissionError('Report permission revoked')
        columns=CONFIG[job.section][3]
        # Read a consistent database snapshot during generation; the requested dates are event-time filters,
        # not an as-of reconstruction. Inventory/compliance reports are current-state snapshots.
        with transaction.atomic():
            if connection.vendor=='postgresql':
                with connection.cursor() as cur: cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            qs=qs_for(job.section,job.organisation)
            field=DATE_FIELDS.get(job.section)
            if field: qs=qs.filter(**{field+'__gte':job.start,field+'__lt':job.end})
            rows=([getattr(o,c) for c in columns] for o in qs.iterator(chunk_size=1000))
            data,count=generate(job.format,columns,rows,title=f'DataManOne | {job.section} | {job.end.date()} UTC')
        if not can_report(job.owner,job.organisation): raise PermissionError('Report permission revoked')
        now=timezone.now()
        if fenced.update(state='ready',artifact=data,digest=hashlib.sha256(data).hexdigest(),row_count=count,lease=None,lease_until=None,expires_at=now+timedelta(days=7),updated_at=now,error=''):
            audit(job.organisation,job.owner,'report_ready',job.public_id)
    except Exception as e:
        error='Report exceeds resource budget; narrow the lookback window.' if isinstance(e,OverflowError) else 'Report permission revoked.' if isinstance(e,PermissionError) else 'Report generation failed; inspect worker logs.'
        if fenced.update(state='failed',error=error,lease=None,lease_until=None,updated_at=timezone.now()):
            audit(job.organisation,job.owner,'report_failed',job.public_id)
        # Do not log exception text: it may contain data from a report.
        import logging
        logging.getLogger(__name__).warning('Report %s failed: %s',job.public_id,type(e).__name__)
    return True


def expire_reports():
    now=timezone.now(); count=0
    for org_id in Organisation.objects.filter(legal_hold=False).values_list('pk',flat=True):
        with transaction.atomic():
            org=Organisation.objects.select_for_update().get(pk=org_id)
            if not org.legal_hold:
                count+=ReportJob.objects.filter(organisation=org,state='ready',expires_at__lte=now).update(state='expired',artifact=None,updated_at=now)
    return count
