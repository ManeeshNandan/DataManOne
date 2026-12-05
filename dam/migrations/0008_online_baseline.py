from django.db import migrations, models
import django.db.models.deletion

class Migration(migrations.Migration):
    dependencies=[('dam','0007_report_jobs')]
    operations=[migrations.CreateModel(name='OnlineBaseline',fields=[
        ('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),
        ('stream_key',models.CharField(max_length=64)),('state',models.JSONField(default=dict)),
        ('last_occurred_at',models.DateTimeField(blank=True,null=True)),('updated_at',models.DateTimeField(auto_now=True)),
        ('asset',models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,to='dam.asset'))],
        options={'constraints':[models.UniqueConstraint(fields=('asset','stream_key'),name='dmo_online_stream_unique')]})]
