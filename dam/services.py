import hashlib, secrets
from datetime import timedelta
from django.db import transaction, connection
from django.core.exceptions import PermissionDenied
from django.utils import timezone
from .models import *
from engine.events import normalize
from engine.rules import matches, anomaly, SEVERITY, DEFAULT_POLICIES
from addons.builtin import REGISTRY, classify, posture

def audit(org, actor, action, target=''):
    AuditEntry.objects.create(organisation=org,actor=str(actor)[:150],action=action[:80],target=str(target)[:200])

def issue_token():
    token = secrets.token_urlsafe(48)
    return token, hashlib.sha256(token.encode()).hexdigest()

def authenticate_agent(request):
    header = request.headers.get('Authorization','')
    if not header.startswith('Bearer ') or len(header)>200: return None
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    agent=Agent.objects.select_related('asset__organisation').filter(token_hash=digest,active=True,asset__active=True).first()
    import os,json
    if agent and os.getenv('DMO_AGENT_CERT_MAP'):
        from pathlib import Path
        from agent.trust import bound
        try:
            if request.META.get('HTTP_X_DMO_MTLS')!='SUCCESS' or not bound(agent.public_id,request.META.get('HTTP_X_DMO_CERT',''),json.loads(Path(os.environ['DMO_AGENT_CERT_MAP']).read_text())):return None
        except (OSError,ValueError,TypeError):return None
    return agent

class CollectorUnauthorized(PermissionDenied):
    """Collector authorization changed before the write transaction."""


def lock_collector_rows(agent):
    """Acquire asset then agent in a consistent order inside a transaction.

    PostgreSQL holds both row locks until commit. SQLite is development-only
    and does not provide the same row-level concurrency guarantee.
    """
    if not connection.in_atomic_block:
        raise RuntimeError('Collector lock requires a transaction')
    try:
        asset = Asset.objects.select_for_update(no_key=True).get(pk=agent.asset_id)
        current = Agent.objects.select_for_update().get(pk=agent.pk, asset_id=asset.pk)
    except (Asset.DoesNotExist, Agent.DoesNotExist) as exc:
        raise CollectorUnauthorized('Collector unavailable') from exc
    current.asset = asset
    return current


def authorized_collector(agent):
    current = lock_collector_rows(agent)
    if not current.active or not current.asset.active or not secrets.compare_digest(current.token_hash, agent.token_hash):
        raise CollectorUnauthorized('Collector authorization changed')
    return current


@transaction.atomic
def heartbeat(agent):
    current = authorized_collector(agent)
    Agent.objects.filter(pk=current.pk).update(last_seen=timezone.now())
    return {'ok':True}


def enabled(org,key):
    setting = AddonSetting.objects.filter(organisation=org,key=key).first()
    from engine.addon_config import is_enabled
    return is_enabled({key: setting.enabled} if setting else {}, key)

def seed_policies(org):
    from governance.services import revision
    for data in DEFAULT_POLICIES:
        with transaction.atomic():
            p,created=Policy.objects.get_or_create(organisation=org,name=data['name'],defaults=data)
            if created:revision(p,'default_policy_installer')

def new_alert(event,key,title,severity):
    alert, created = Alert.objects.get_or_create(event=event,rule_key=key,defaults={'asset':event.asset,'title':title,'severity':severity})
    if created and event.asset.organisation.alert_email:
        Notification.objects.create(alert=alert,recipient=event.asset.organisation.alert_email)
    return SEVERITY[severity]

def known_source_ids(asset, validated):
    """Bounded ID-only prefetch while the asset write lock is held.

    Read live identities before archive tombstones: an archived event removed
    between the two reads is still represented in at least one result.
    """
    ids = list(dict.fromkeys(data['source_id'] for data in validated))
    known = set()
    for offset in range(0, len(ids), 500):
        batch = ids[offset:offset+500]
        known.update(Event.objects.filter(asset=asset, source_id__in=batch).order_by().values_list('source_id', flat=True))
        known.update(ArchiveMembership.objects.filter(asset_public_id=asset.public_id, source_id__in=batch).order_by().values_list('source_id', flat=True))
    return known


@transaction.atomic
def ingest(agent, items):
    # Validate entire batch first. Source IDs support safe retries.
    validated = [normalize(item) for item in items]
    agent = authorized_collector(agent)
    org = agent.asset.organisation
    known = known_source_ids(agent.asset, validated)
    # Replay-only batches need no detector or policy configuration reads.
    if all(data['source_id'] in known for data in validated):
        Agent.objects.filter(pk=agent.pk).update(last_seen=timezone.now())
        return {'accepted':0,'duplicates':len(validated)}
    policies = list(Policy.objects.filter(organisation=org,enabled=True))
    # Consistent add-on configuration snapshot for this batch, not one query per detector.
    from engine.addon_config import is_enabled
    addon_settings = dict(AddonSetting.objects.filter(organisation=org).values_list('key','enabled'))
    active_addons = {k for k in REGISTRY if is_enabled(addon_settings,k)}
    from enterprise.sdk import plugins,evaluate
    from enterprise.dispatch import enqueue
    detectors=plugins()
    accepted = duplicate = 0
    for data in validated:
        if data['source_id'] in known:
            duplicate += 1; continue
        event, created = Event.objects.get_or_create(asset=agent.asset,source_id=data['source_id'],defaults={**data,'agent':agent})
        known.add(data['source_id'])
        if not created:
            duplicate += 1; continue
        accepted += 1
        risk = 0
        for policy in policies:
            if matches(data,vars(policy)): risk=max(risk,new_alert(event,f'policy:{policy.pk}',policy.name,policy.severity))
        if 'volume_anomaly' in active_addons and event.rows is not None:
            history = Event.objects.filter(asset=agent.asset,db_user=event.db_user,operation=event.operation,object_name=event.object_name,occurred_at__lt=event.occurred_at,rows__isnull=False).order_by('-occurred_at').values_list('rows',flat=True)[:100]
            if anomaly(event.rows,list(history)): risk=max(risk,new_alert(event,'addon:volume','Abnormal row volume','high'))
        if 'seasonal_volume' in active_addons and event.rows is not None:
            from engine.behaviour import seasonal_volume
            historic=Event.objects.filter(asset=event.asset,database=event.database,db_user=event.db_user,operation=event.operation,object_name=event.object_name,occurred_at__lt=event.occurred_at,rows__isnull=False,occurred_at__week_day=(event.occurred_at.isoweekday()%7)+1,occurred_at__hour=event.occurred_at.hour).order_by('-occurred_at').values_list('rows',flat=True)[:100]
            finding=seasonal_volume(event.rows,list(historic))
            if finding['anomalous']:risk=max(risk,new_alert(event,'addon:seasonal','Unusual volume for historical weekday/hour','high'))
        if 'adaptive_volume' in active_addons and event.rows is not None:
            from engine.adaptive import score
            historic=Event.objects.filter(asset=event.asset,database=event.database,db_user=event.db_user,operation=event.operation,object_name=event.object_name,occurred_at__lt=event.occurred_at,rows__isnull=False).order_by('-occurred_at','-pk').values_list('rows',flat=True)[:500]
            if score(event.rows,list(reversed(list(historic))))['anomalous']:risk=max(risk,new_alert(event,'addon:adaptive','Unusual volume against adaptive baseline','high'))
        if 'online_volume' in active_addons and event.rows is not None:
            from governance.online import observe
            if observe(event)['anomalous']:risk=max(risk,new_alert(event,'addon:online','Unusual volume against persistent online baseline','high'))
        if 'login_burst' in active_addons and event.operation=='LOGIN' and event.status=='failed':
            cohort=Event.objects.filter(asset=agent.asset,operation='LOGIN',status='failed',db_user=event.db_user,occurred_at__gte=event.occurred_at-timedelta(minutes=5),occurred_at__lte=event.occurred_at)
            if event.client_ip: cohort=cohort.filter(client_ip=event.client_ip)
            if cohort.count()>=10 and not Alert.objects.filter(asset=agent.asset,rule_key='addon:login_burst',event__db_user=event.db_user,event__occurred_at__gte=event.occurred_at-timedelta(minutes=5),event__occurred_at__lte=event.occurred_at).exists():
                risk=max(risk,new_alert(event,'addon:login_burst','Failed authentication burst','high'))
        if 'sensitive_access' in active_addons and event.operation=='SELECT' and event.object_name and Classification.objects.filter(asset=agent.asset,database=event.database,table__iexact=event.object_name,reviewed=True).exists():
            risk=max(risk,new_alert(event,'addon:sensitive','Reviewed sensitive object accessed','medium'))
        for key,detector in detectors.items():
            if is_enabled(addon_settings,"plugin:"+key):
                for finding in evaluate(detector,data):
                    risk=max(risk,new_alert(event,"plugin:"+key+":"+finding["key"],finding["title"],finding["severity"]))
        from governance.services import inspect_event
        risk=max(risk,inspect_event(event))
        if risk:
            event.risk=risk
            Event.objects.filter(pk=event.pk).update(risk=risk)
        enqueue(event)
    Agent.objects.filter(pk=agent.pk).update(last_seen=timezone.now())
    return {'accepted':accepted,'duplicates':duplicate}

@transaction.atomic
def inventory(agent, payload):
    from engine.metadata import inventory_payload
    database,columns,settings=inventory_payload(payload)
    agent=authorized_collector(agent)
    for c in columns:
        cat=classify(c['table'],c['column'])
        if cat: Classification.objects.get_or_create(asset=agent.asset,database=database,table=c['table'],column=c['column'],defaults={'category':cat})
    if enabled(agent.asset.organisation,'posture'):
        found=posture(settings)
        for f in found: Finding.objects.update_or_create(asset=agent.asset,check_key=f['check_key'],defaults={**f,'state':'open'})
    Agent.objects.filter(pk=agent.pk).update(last_seen=timezone.now())
    return {'columns_received':len(columns)}
