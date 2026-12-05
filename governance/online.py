"""Transactional adapter: called once for each accepted event in ingestion."""
from django.db import transaction
from django.utils import timezone
from datetime import timedelta
from dam.models import Asset,OnlineBaseline
from governance.logic import fingerprint
from engine.online import update

@transaction.atomic
def observe(event):
    if event.rows is None or event.status!='success' or event.occurred_at>timezone.now()+timedelta(minutes=5):return {'evaluated':False,'anomalous':False}
    # Serialize creation and state updates per asset; never share state across tenants.
    Asset.objects.select_for_update(no_key=True).get(pk=event.asset_id)
    key=fingerprint([event.database,event.db_user,event.operation,event.object_name])
    objects=OnlineBaseline.objects.filter(asset_id=event.asset_id)
    obj=objects.filter(stream_key=key).first()
    if obj is None:
        if objects.count()>=10000:return {'evaluated':False,'anomalous':False,'capacity':True}
        obj=OnlineBaseline.objects.create(asset_id=event.asset_id,stream_key=key)
    if obj.last_occurred_at is not None and event.occurred_at<=obj.last_occurred_at:
        return {'evaluated':False,'anomalous':False,'late':True}
    obj.state,result=update(obj.state,event.rows)
    obj.last_occurred_at=event.occurred_at
    obj.save(update_fields=['state','last_occurred_at','updated_at'])
    return result
