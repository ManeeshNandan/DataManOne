import uuid
from django.conf import settings
from django.db import models
from django.core.validators import MinValueValidator, MaxValueValidator
from django.utils import timezone

class Organisation(models.Model):
    name = models.CharField(max_length=160, unique=True)
    retention_days = models.PositiveIntegerField(default=90,validators=[MinValueValidator(1),MaxValueValidator(3650)])
    alert_email = models.EmailField(blank=True)
    legal_hold = models.BooleanField(default=False)
    def __str__(self): return self.name

class Membership(models.Model):
    ROLES = [('admin','Organisation administrator'),('analyst','Security analyst'),('auditor','Auditor'),('viewer','Viewer')]
    organisation = models.ForeignKey(Organisation,on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.CASCADE)
    role = models.CharField(max_length=16,choices=ROLES,default='viewer')
    class Meta:
        constraints = [models.UniqueConstraint(fields=['organisation','user'],name='unique_org_user')]
    def __str__(self): return f'{self.user} / {self.organisation}'

class Asset(models.Model):
    ENGINES = [(x,x) for x in ('postgresql','mysql','mariadb','sqlserver','oracle','mongodb','redis','clickhouse','cockroachdb','db2','sqlite','cassandra','elasticsearch','rds','azure_sql','cloud_sql','other')]
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT)
    public_id = models.UUIDField(default=uuid.uuid4,unique=True,editable=False)
    name = models.CharField(max_length=160)
    engine = models.CharField(max_length=24,choices=ENGINES)
    host = models.CharField(max_length=255,blank=True)
    port = models.PositiveIntegerField(default=5432,validators=[MinValueValidator(1),MaxValueValidator(65535)])
    environment = models.CharField(max_length=40,default='production')
    active = models.BooleanField(default=True)
    def __str__(self): return self.name

class Agent(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    public_id = models.UUIDField(default=uuid.uuid4,unique=True,editable=False)
    name = models.CharField(max_length=160)
    token_hash = models.CharField(max_length=64,editable=False)
    active = models.BooleanField(default=True)
    last_seen = models.DateTimeField(null=True,blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    def __str__(self): return self.name

class Event(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    agent = models.ForeignKey(Agent,on_delete=models.PROTECT)
    source_id = models.UUIDField()
    occurred_at = models.DateTimeField(db_index=True)
    received_at = models.DateTimeField(auto_now_add=True,db_index=True)
    database = models.CharField(max_length=128,blank=True)
    db_user = models.CharField(max_length=128,blank=True)
    app = models.CharField(max_length=128,blank=True)
    client_ip = models.GenericIPAddressField(null=True,blank=True)
    session = models.CharField(max_length=128,blank=True)
    operation = models.CharField(max_length=32,db_index=True)
    object_name = models.CharField(max_length=255,blank=True)
    status = models.CharField(max_length=16,default='unknown')
    rows = models.BigIntegerField(null=True,blank=True)
    duration_ms = models.FloatField(null=True,blank=True)
    fingerprint = models.CharField(max_length=64,blank=True)
    risk = models.PositiveSmallIntegerField(default=0)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['asset','source_id'],name='unique_asset_event')]
        indexes = [models.Index(fields=['asset','-occurred_at'],name='dmo_event_asset_time'),models.Index(fields=['asset','db_user','-occurred_at'],name='dmo_event_user_time')]
        ordering = ['-occurred_at','-pk']

class Policy(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.CASCADE)
    name = models.CharField(max_length=160)
    enabled = models.BooleanField(default=True)
    operation = models.CharField(max_length=32,blank=True,help_text='Blank = any operation; uppercase SQL command or LOGIN.')
    object_pattern = models.CharField(max_length=255,blank=True,help_text='Case-insensitive shell glob, e.g. public.patient*')
    user_pattern = models.CharField(max_length=128,blank=True)
    status = models.CharField(max_length=16,blank=True,choices=[('','Any'),('failed','Failed'),('success','Success'),('unknown','Unknown')])
    min_rows = models.PositiveBigIntegerField(null=True,blank=True)
    outside_hours = models.BooleanField(default=False,help_text='UTC hours; outside 08:00–18:00.')
    allowed_cidr = models.CharField(max_length=64,blank=True,help_text='Trigger if known client IP is outside this network.')
    severity = models.CharField(max_length=10,choices=[(x,x.title()) for x in ['low','medium','high','critical']],default='high')
    def __str__(self): return self.name

class Alert(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    event = models.ForeignKey(Event,on_delete=models.SET_NULL,null=True,blank=True)
    rule_key = models.CharField(max_length=160)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10)
    state = models.CharField(max_length=16,choices=[(x,x.title()) for x in ['open','acknowledged','resolved']],default='open')
    created_at = models.DateTimeField(auto_now_add=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['event','rule_key'],name='unique_event_rule')]
        ordering = ['-created_at']

class Incident(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT)
    alert = models.ForeignKey(Alert,on_delete=models.SET_NULL,null=True,blank=True)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10,choices=[(x,x.title()) for x in ['low','medium','high','critical']],default='high')
    state = models.CharField(max_length=16,choices=[(x,x.title()) for x in ['open','investigating','contained','resolved']],default='open')
    owner = models.CharField(max_length=128,blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

class Classification(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    database = models.CharField(max_length=128,blank=True)
    table = models.CharField(max_length=255)
    column = models.CharField(max_length=128)
    category = models.CharField(max_length=40)
    reviewed = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['asset','database','table','column'],name='unique_classification')]

class Finding(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    check_key = models.CharField(max_length=100)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10)
    evidence = models.CharField(max_length=255,blank=True)
    state = models.CharField(max_length=16,choices=[('open','Open'),('resolved','Resolved')],default='open')
    updated_at = models.DateTimeField(auto_now=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['asset','check_key'],name='unique_asset_check')]

class Control(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT)
    framework = models.CharField(max_length=80)
    reference = models.CharField(max_length=80)
    title = models.CharField(max_length=200)
    status = models.CharField(max_length=20,choices=[('not_reviewed','Not reviewed'),('in_progress','In progress'),('met','Met (self-assessed)'),('gap','Gap')],default='not_reviewed')
    evidence = models.TextField(blank=True,help_text='Reference to protected evidence; do not paste secrets.')
    owner = models.CharField(max_length=128,blank=True)

class AddonSetting(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.CASCADE)
    key = models.CharField(max_length=80)
    enabled = models.BooleanField(default=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['organisation','key'],name='unique_org_addon')]

class Notification(models.Model):
    alert = models.OneToOneField(Alert,on_delete=models.CASCADE)
    recipient = models.EmailField()
    sent_at = models.DateTimeField(null=True,blank=True)
    attempts = models.PositiveIntegerField(default=0)
    next_attempt = models.DateTimeField(default=timezone.now)

class AuditEntry(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT,null=True,blank=True)
    actor = models.CharField(max_length=150)
    action = models.CharField(max_length=80)
    target = models.CharField(max_length=200,blank=True)
    created_at = models.DateTimeField(auto_now_add=True,db_index=True)
    class Meta:
        ordering = ['-created_at']

class Delivery(models.Model):
    event = models.ForeignKey(Event,on_delete=models.CASCADE)
    sink = models.CharField(max_length=20,choices=[(x,x) for x in ('clickhouse','kafka','syslog')])
    delivered_at = models.DateTimeField(null=True,blank=True)
    next_attempt = models.DateTimeField(default=timezone.now,db_index=True)
    attempts = models.PositiveIntegerField(default=0)
    class Meta:
        constraints=[models.UniqueConstraint(fields=['event','sink'],name='unique_event_sink')]
        indexes=[models.Index(fields=['sink','delivered_at','next_attempt'],name='dmo_delivery_pending')]

class MetadataSnapshot(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    database = models.CharField(max_length=128)
    kind = models.CharField(max_length=24)
    captured_at = models.DateTimeField()
    received_at = models.DateTimeField(auto_now_add=True)
    complete = models.BooleanField(default=False)
    digest = models.CharField(max_length=64)
    records = models.JSONField(default=list)
    changes = models.JSONField(default=dict)
    class Meta:
        constraints=[models.UniqueConstraint(fields=['asset','database','kind','captured_at','digest'],name='unique_metadata_snapshot')]
        indexes=[models.Index(fields=['asset','database','kind','-captured_at'],name='dmo_snapshot_latest')]

class AccessReview(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    account = models.CharField(max_length=128)
    requested_access = models.CharField(max_length=255)
    justification = models.TextField(max_length=4000)
    expires_at = models.DateTimeField()
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.PROTECT,related_name='+')
    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.PROTECT,null=True,blank=True,related_name='+')
    state = models.CharField(max_length=16,default='pending')
    decision_note = models.TextField(blank=True,max_length=4000)
    created_at = models.DateTimeField(auto_now_add=True)
    reviewed_at = models.DateTimeField(null=True,blank=True)

class PolicyRevision(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT)
    policy = models.ForeignKey(Policy,on_delete=models.PROTECT)
    actor = models.CharField(max_length=150)
    configuration = models.JSONField()
    digest = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

class Honeytoken(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.PROTECT)
    database = models.CharField(max_length=128)
    object_name = models.CharField(max_length=255,help_text='Existing DBA-provisioned decoy table; exact name, no record values.')
    enabled = models.BooleanField(default=True)
    class Meta:
        constraints=[models.UniqueConstraint(fields=['asset','database','object_name'],name='unique_honeytoken')]

class InvestigationNote(models.Model):
    incident = models.ForeignKey(Incident,on_delete=models.PROTECT)
    author = models.CharField(max_length=150)
    note = models.TextField(max_length=4000)
    evidence_reference = models.CharField(max_length=255,blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

class UserMFA(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL,on_delete=models.CASCADE)
    encrypted_secret = models.TextField()
    last_counter = models.BigIntegerField(default=-1)
    recovery_hashes = models.JSONField(default=list)
    enabled = models.BooleanField(default=False)

class RateBucket(models.Model):
    key = models.CharField(max_length=64,primary_key=True)
    window = models.BigIntegerField()
    count = models.PositiveIntegerField(default=0)

class ArchiveReceipt(models.Model):
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT)
    digest = models.CharField(max_length=64)
    previous = models.CharField(max_length=64,blank=True)
    object_key = models.CharField(max_length=255)
    object_version = models.CharField(max_length=1024)
    retain_until = models.DateTimeField()
    event_count = models.PositiveIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    class Meta:
        constraints=[models.UniqueConstraint(fields=['organisation','digest'],name='unique_archive_receipt')]

class ArchiveMembership(models.Model):
    event = models.OneToOneField(Event,on_delete=models.SET_NULL,null=True,blank=True)
    receipt = models.ForeignKey(ArchiveReceipt,on_delete=models.PROTECT)
    source_id = models.UUIDField()
    asset_public_id = models.UUIDField()
    class Meta:
        constraints=[models.UniqueConstraint(fields=['asset_public_id','source_id'],name='unique_archived_source')]

class IdentityChallenge(models.Model):
    key = models.CharField(max_length=64,primary_key=True)
    kind = models.CharField(max_length=12)
    binding = models.CharField(max_length=64)
    payload = models.JSONField(default=dict)
    expires_at = models.DateTimeField(db_index=True)

class ReportSchedule(models.Model):
    organisation = models.ForeignKey(Organisation, on_delete=models.PROTECT)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    section = models.CharField(max_length=24, choices=[(x,x) for x in ('activity','sessions','alerts','incidents','findings','classification','compliance','audit')])
    format = models.CharField(max_length=4, choices=[('pdf','PDF'),('xlsx','Excel')])
    interval_days = models.PositiveSmallIntegerField(default=1, choices=[(1,'Daily'),(7,'Weekly')])
    lookback_days = models.PositiveSmallIntegerField(default=7, validators=[MinValueValidator(1),MaxValueValidator(365)])
    next_run = models.DateTimeField(default=timezone.now, db_index=True)
    enabled = models.BooleanField(default=True)

class ReportJob(models.Model):
    organisation = models.ForeignKey(Organisation, on_delete=models.PROTECT)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    schedule = models.ForeignKey(ReportSchedule, on_delete=models.SET_NULL, null=True, blank=True)
    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    section = models.CharField(max_length=24, choices=[(x,x) for x in ('activity','sessions','alerts','incidents','findings','classification','compliance','audit')])
    format = models.CharField(max_length=4, choices=[('pdf','PDF'),('xlsx','Excel')])
    start = models.DateTimeField()
    end = models.DateTimeField()
    state = models.CharField(max_length=12, default='queued', choices=[(x,x) for x in ('queued','running','ready','failed','expired')], db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    lease = models.UUIDField(null=True, blank=True)
    lease_until = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    artifact = models.BinaryField(null=True, blank=True, editable=False)
    digest = models.CharField(max_length=64, blank=True)
    row_count = models.PositiveIntegerField(default=0)
    error = models.CharField(max_length=240, blank=True)

class OnlineBaseline(models.Model):
    asset = models.ForeignKey(Asset,on_delete=models.CASCADE)
    stream_key = models.CharField(max_length=64)
    state = models.JSONField(default=dict)
    last_occurred_at = models.DateTimeField(null=True,blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    class Meta:
        constraints=[models.UniqueConstraint(fields=['asset','stream_key'],name='dmo_online_stream_unique')]

class RetentionDecision(models.Model):
    """Durable evidence retained after local event and delivery rows are removed."""
    organisation = models.ForeignKey(Organisation,on_delete=models.PROTECT)
    digest = models.CharField(max_length=64,unique=True)
    evidence = models.JSONField()
    event_count = models.PositiveIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
