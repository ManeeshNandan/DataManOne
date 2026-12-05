from django.db import migrations,models
class Migration(migrations.Migration):
    dependencies=[('dam','0005_asset_engines')]
    operations=[migrations.CreateModel(name='IdentityChallenge',fields=[('key',models.CharField(max_length=64,primary_key=True,serialize=False)),('kind',models.CharField(max_length=12)),('binding',models.CharField(max_length=64)),('payload',models.JSONField(default=dict)),('expires_at',models.DateTimeField(db_index=True))])]
