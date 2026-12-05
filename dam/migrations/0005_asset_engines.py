from django.db import migrations,models
class Migration(migrations.Migration):
    dependencies=[('dam','0004_archive_ledger')]
    operations=[migrations.AlterField(model_name='asset',name='engine',field=models.CharField(max_length=24,choices=[(x,x) for x in ('postgresql','mysql','mariadb','sqlserver','oracle','mongodb','redis','clickhouse','cockroachdb','db2','sqlite','cassandra','elasticsearch','rds','azure_sql','cloud_sql','other')]))]
