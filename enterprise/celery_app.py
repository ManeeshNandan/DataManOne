import os
from celery import Celery
os.environ.setdefault('DJANGO_SETTINGS_MODULE','config.settings')
app=Celery('datamanone',broker=os.environ['DMO_CELERY_BROKER'])
app.conf.update(task_serializer='json',accept_content=['json'],result_backend=None,task_ignore_result=True,broker_connection_retry_on_startup=True,worker_prefetch_multiplier=1,task_acks_late=True,task_reject_on_worker_lost=True,timezone='UTC',beat_schedule={'deliver-audit-events':{'task':'enterprise.deliver','schedule':15.0}})
@app.task(name='enterprise.deliver',soft_time_limit=250,time_limit=270)
def delivery():
    from enterprise.dispatch import drain
    return drain(20)

app.conf.beat_schedule['generate-reports']={'task':'enterprise.reports','schedule':60.0}
@app.task(name='enterprise.reports',soft_time_limit=1680,time_limit=1740)
def reports():
    from operations.report_jobs import schedule_due,process_one,expire_reports
    schedule_due();process_one();expire_reports()
