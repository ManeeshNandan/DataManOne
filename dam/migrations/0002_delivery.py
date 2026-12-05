from django.db import migrations,models
from django.utils import timezone
class Migration(migrations.Migration):
    dependencies=[('dam','0001_initial')]
    operations=[migrations.CreateModel(name='Delivery',fields=[('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),('sink',models.CharField(max_length=20,choices=[(x,x) for x in ('clickhouse','kafka','syslog')])),('delivered_at',models.DateTimeField(null=True,blank=True)),('next_attempt',models.DateTimeField(default=timezone.now,db_index=True)),('attempts',models.PositiveIntegerField(default=0)),('event',models.ForeignKey('dam.event',on_delete=models.CASCADE))],options={'constraints':[models.UniqueConstraint(fields=['event','sink'],name='unique_event_sink')],'indexes':[models.Index(fields=['sink','delivered_at','next_attempt'],name='dmo_delivery_pending')]})]
