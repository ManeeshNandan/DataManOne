import uuid
import django.db.models.deletion
import django.utils.timezone
import django.core.validators
from django.conf import settings
from django.db import migrations, models

SECTIONS=[(x,x) for x in ('activity','sessions','alerts','incidents','findings','classification','compliance','audit')]
FORMATS=[('pdf','PDF'),('xlsx','Excel')]
class Migration(migrations.Migration):
    dependencies=[('dam','0006_identity_challenge'),migrations.swappable_dependency(settings.AUTH_USER_MODEL)]
    operations=[
        migrations.CreateModel(name='ReportSchedule',fields=[
            ('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),
            ('section',models.CharField(max_length=24,choices=SECTIONS)),('format',models.CharField(max_length=4,choices=FORMATS)),
            ('interval_days',models.PositiveSmallIntegerField(default=1,choices=[(1,'Daily'),(7,'Weekly')])),
            ('lookback_days',models.PositiveSmallIntegerField(default=7,validators=[django.core.validators.MinValueValidator(1),django.core.validators.MaxValueValidator(365)])),
            ('next_run',models.DateTimeField(default=django.utils.timezone.now,db_index=True)),('enabled',models.BooleanField(default=True)),
            ('organisation',models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,to='dam.organisation')),
            ('owner',models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,to=settings.AUTH_USER_MODEL))]),
        migrations.CreateModel(name='ReportJob',fields=[
            ('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),
            ('public_id',models.UUIDField(default=uuid.uuid4,unique=True,editable=False)),
            ('section',models.CharField(max_length=24,choices=SECTIONS)),('format',models.CharField(max_length=4,choices=FORMATS)),
            ('start',models.DateTimeField()),('end',models.DateTimeField()),
            ('state',models.CharField(max_length=12,default='queued',choices=[(x,x) for x in ('queued','running','ready','failed','expired')],db_index=True)),
            ('created_at',models.DateTimeField(auto_now_add=True)),('updated_at',models.DateTimeField(auto_now=True)),
            ('lease',models.UUIDField(null=True,blank=True)),('lease_until',models.DateTimeField(null=True,blank=True)),('expires_at',models.DateTimeField(null=True,blank=True)),
            ('artifact',models.BinaryField(null=True,blank=True,editable=False)),('digest',models.CharField(max_length=64,blank=True)),('row_count',models.PositiveIntegerField(default=0)),('error',models.CharField(max_length=240,blank=True)),
            ('organisation',models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,to='dam.organisation')),
            ('owner',models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,to=settings.AUTH_USER_MODEL)),
            ('schedule',models.ForeignKey(on_delete=django.db.models.deletion.SET_NULL,null=True,blank=True,to='dam.reportschedule'))])]
