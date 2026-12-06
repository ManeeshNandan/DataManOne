from datetime import timedelta
from django.db import transaction
from django.utils import timezone
from django.core.exceptions import PermissionDenied
from dam.models import Agent, MetadataSnapshot, Asset, Finding, PolicyRevision, AccessReview, Honeytoken, Alert, Classification
from .logic import check_snapshot,fingerprint,schema_delta,posture_checks,correlation

@transaction.atomic
def capture(agent,payload):
    data=check_snapshot(payload); records=data.pop('records'); digest=fingerprint(records)
    from dam.services import authorized_collector
    agent=authorized_collector(agent)
    prior=MetadataSnapshot.objects.filter(asset=agent.asset,database=data['database'],kind=data['kind'],complete=True,captured_at__lt=data['captured_at']).order_by('-captured_at').first()
    delta=schema_delta(prior.records,records) if prior and data['complete'] and data['kind']=='schema' else {}
    obj,created=MetadataSnapshot.objects.get_or_create(asset=agent.asset,database=data['database'],kind=data['kind'],captured_at=data['captured_at'],digest=digest,defaults={'records':records,'complete':data['complete'],'changes':delta})
    if created:
        for key,title,severity,evidence in posture_checks(data['kind'],records):
            Finding.objects.update_or_create(asset=agent.asset,check_key=key,defaults={'title':title[:200],'severity':severity,'evidence':evidence[:255],'state':'open'})
        if any(delta.values()):
            Finding.objects.update_or_create(asset=agent.asset,check_key='schema:'+fingerprint([data['database'],digest])[:30],defaults={'title':'Schema drift observed','severity':'medium','evidence':str({k:len(v) for k,v in delta.items()}),'state':'open'})
    Agent.objects.filter(pk=agent.pk).update(last_seen=timezone.now())
    return {'snapshot':obj.pk,'created':created}

def revision(policy,actor):
    fields=('name','enabled','operation','object_pattern','user_pattern','status','min_rows','outside_hours','allowed_cidr','severity')
    cfg={k:getattr(policy,k) for k in fields}
    return PolicyRevision.objects.create(organisation=policy.organisation,policy=policy,actor=str(actor),configuration=cfg,digest=fingerprint(cfg))

@transaction.atomic
def decide(org,pk,user,approve,note):
    from dam.services import audit
    record=AccessReview.objects.select_for_update().filter(pk=pk,asset__organisation=org).first()
    if not record or record.requested_by_id==user.pk or record.state!='pending' or record.expires_at<=timezone.now(): raise PermissionDenied('Pending, unexpired request and independent reviewer required.')
    record.state='approved' if approve else 'rejected';record.reviewed_by=user;record.reviewed_at=timezone.now();record.decision_note=note;record.save(update_fields=['state','reviewed_by','reviewed_at','decision_note'])
    audit(org,user,'access_review_'+record.state,str(record.pk));return record

def inspect_event(event):
    from dam.services import new_alert
    risk=0
    if event.object_name and Honeytoken.objects.filter(asset=event.asset,database=event.database,object_name=event.object_name,enabled=True).exists():
        risk=max(risk,new_alert(event,'governance:honeytoken','Decoy database object accessed','critical'))
    sensitive=bool(event.object_name and Classification.objects.filter(asset=event.asset,database=event.database,table__iexact=event.object_name,reviewed=True).exists())
    if sensitive and event.operation in ('SELECT','COPY') and event.rows is not None and event.rows>=10000:
        risk=max(risk,new_alert(event,'governance:dlp','Large sensitive-object access; investigate authorisation','critical'))
    if event.db_user:
        recent=Alert.objects.filter(asset=event.asset,event__db_user=event.db_user,event__database=event.database,event__occurred_at__gte=event.occurred_at-timedelta(minutes=15),event__occurred_at__lte=event.occurred_at).values_list('rule_key',flat=True)[:300]
        tags=set()
        for key in recent:
            if key=='addon:login_burst':tags.add('auth')
            if key=='addon:sensitive':tags.add('sensitive')
            if key in ('addon:volume','governance:dlp'):tags.add('bulk')
            if key=='governance:honeytoken':tags.add('honeytoken')
        if event.operation in ('GRANT','REVOKE'):tags.add('privilege')
        if event.operation in ('DROP TABLE','TRUNCATE','ALTER TABLE'):tags.add('ddl')
        score,evidence=correlation(tags)
        if score>=70 and len(evidence)>=2: risk=max(risk,new_alert(event,'governance:correlation','Correlated signals: '+', '.join(evidence),'high' if score<90 else 'critical'))
    return risk
