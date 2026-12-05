from django.db import migrations, models
import django.db.models.deletion

class Migration(migrations.Migration):
    dependencies=[('dam','0008_online_baseline')]
    operations=[migrations.CreateModel(name='RetentionDecision',fields=[
        ('id',models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name='ID')),
        ('digest',models.CharField(max_length=64,unique=True)),
        ('evidence',models.JSONField()),('event_count',models.PositiveIntegerField()),
        ('created_at',models.DateTimeField(auto_now_add=True)),
        ('organisation',models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,to='dam.organisation'))])]
