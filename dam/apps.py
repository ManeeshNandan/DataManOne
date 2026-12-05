from django.apps import AppConfig

class DamConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'dam'

    def ready(self):
        from django.contrib.auth.signals import user_logged_in
        from governance.session_security import clear_on_login
        user_logged_in.connect(clear_on_login, dispatch_uid='dmo_clear_mfa_on_login')
