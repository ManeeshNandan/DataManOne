import os,hmac
from django.http import HttpResponse,JsonResponse
from django.db import connection
from django.views.decorators.http import require_GET
from django.utils import timezone
from datetime import timedelta

@require_GET
def ready(request):
    try:
        with connection.cursor() as cursor:
            if connection.vendor == 'postgresql':
                from operations.ha import writable
                cursor.execute("SELECT pg_is_in_recovery(), current_setting('transaction_read_only')")
                if not writable(cursor.fetchone()):
                    return JsonResponse({'ready': False}, status=503)
            else:
                cursor.execute('SELECT 1');cursor.fetchone()
        # A reachable empty or partially migrated database is not ready. Update this
        # expected schema marker whenever a new application migration is shipped.
        from django.db.migrations.recorder import MigrationRecorder
        if not MigrationRecorder(connection).migration_qs.filter(app='dam',name='0009_retention_decision').exists():
            return JsonResponse({'ready':False},status=503)
    except Exception:return JsonResponse({'ready':False},status=503)
    return JsonResponse({'ready':True})

@require_GET
def metrics(request):
    token=os.getenv('DMO_METRICS_TOKEN','');header=request.headers.get('Authorization','')
    if len(token)<32 or not hmac.compare_digest(header.encode('utf-8'),('Bearer '+token).encode('utf-8')):return HttpResponse(status=403)
    from dam.models import Agent,Delivery,Alert,ReportJob,Notification
    from operations.monitoring import render_metrics
    now=timezone.now()
    active=Agent.objects.filter(active=True)
    pending=Delivery.objects.filter(delivered_at__isnull=True)
    try:
        from django.db.models import Q
        cutoff=now-timedelta(minutes=5)
        notifications=Notification.objects.filter(sent_at__isnull=True)
        values={
            'dmo_collectors_active':active.count(),
            'dmo_collectors_recent':active.filter(last_seen__gte=cutoff).count(),
            'dmo_collectors_stale':active.filter(Q(last_seen__lt=cutoff)|Q(last_seen__isnull=True)).count(),
            'dmo_delivery_pending':pending.count(),
            'dmo_delivery_due':pending.filter(next_attempt__lte=now).count(),
            'dmo_delivery_retrying':pending.filter(attempts__gt=0).count(),
            'dmo_alerts_open':Alert.objects.filter(state='open').count(),
            'dmo_reports_queued':ReportJob.objects.filter(state='queued').count(),
            'dmo_reports_running':ReportJob.objects.filter(state='running').count(),
            'dmo_reports_stalled':ReportJob.objects.filter(state='running').filter(Q(lease_until__lte=now)|Q(lease_until__isnull=True)).count(),
            'dmo_reports_failed':ReportJob.objects.filter(state='failed').count(),
            'dmo_notifications_pending':notifications.count(),
            'dmo_notifications_retrying':notifications.filter(attempts__gt=0).count(),
        }
        return HttpResponse(render_metrics(values),content_type='text/plain; version=0.0.4; charset=utf-8')
    except Exception:
        return HttpResponse(status=503)
