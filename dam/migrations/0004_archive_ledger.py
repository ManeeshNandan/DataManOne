from django.db import migrations,models
import django.db.models.deletion as d
class Migration(migrations.Migration):
    dependencies=[('dam','0003_governance')]
    operations=[
        migrations.CreateModel(name='ArchiveReceipt',fields=[('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),('organisation',models.ForeignKey(to='dam.organisation',on_delete=d.PROTECT)),('digest',models.CharField(max_length=64)),('previous',models.CharField(max_length=64,blank=True)),('object_key',models.CharField(max_length=255)),('object_version',models.CharField(max_length=1024)),('retain_until',models.DateTimeField()),('event_count',models.PositiveIntegerField()),('created_at',models.DateTimeField(auto_now_add=True))],options={'constraints':[models.UniqueConstraint(fields=['organisation','digest'],name='unique_archive_receipt')]}),
        migrations.CreateModel(name='ArchiveMembership',fields=[('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),('event',models.OneToOneField(to='dam.event',on_delete=d.SET_NULL,null=True,blank=True)),('receipt',models.ForeignKey(to='dam.archivereceipt',on_delete=d.PROTECT)),('source_id',models.UUIDField()),('asset_public_id',models.UUIDField())],options={'constraints':[models.UniqueConstraint(fields=['asset_public_id','source_id'],name='unique_archived_source')]}),
    ]
