from datetime import timedelta
from django.db import transaction,connection
from django.utils import timezone
from dam.models import Delivery
from .sinks import configured,body,deliver

def enqueue(event):
    Delivery.objects.bulk_create([Delivery(event=event,sink=name) for name in configured()],ignore_conflicts=True)

def drain(limit=100):
    processed=0
    for _ in range(limit):
        with transaction.atomic():
            query=Delivery.objects.filter(delivered_at__isnull=True,next_attempt__lte=timezone.now()).order_by('next_attempt','pk')
            if connection.features.has_select_for_update_skip_locked:query=query.select_for_update(skip_locked=True)
            elif connection.features.has_select_for_update:query=query.select_for_update()
            job=query.first()
            if job is None:break
            try:deliver(job.sink,body(job.event));job.delivered_at=timezone.now()
            except Exception:job.attempts+=1;job.next_attempt=timezone.now()+timedelta(seconds=min(3600,2**min(job.attempts,12)))
            job.save(update_fields=['delivered_at','attempts','next_attempt']);processed+=1
    return processed
