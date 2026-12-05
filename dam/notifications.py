"""Bounded email delivery; caller must hold the existing maintenance lock."""
from datetime import timedelta
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.mail import EmailMessage
from django.core.validators import validate_email
from django.db import transaction
from django.utils import timezone
from dam.models import Notification, Organisation
from engine.notification import mail_content, retry_minutes, transport_allowed


def drain_notifications(limit=100):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError('Invalid notification limit')
    if not transport_allowed(settings.DEBUG, settings.EMAIL_BACKEND, settings.EMAIL_USE_TLS, settings.EMAIL_USE_SSL):
        raise ValueError('Verified SMTP TLS required; development mail backends are debug-only')
    report = {'sent': 0, 'retrying': 0, 'deferred': 0}
    ids = list(Notification.objects.filter(sent_at__isnull=True, next_attempt__lte=timezone.now())
               .order_by('next_attempt', 'pk').values_list('pk', flat=True)[:limit])
    for pk in ids:
        with transaction.atomic():
            n = Notification.objects.select_for_update().select_related('alert__asset').filter(pk=pk, sent_at__isnull=True, next_attempt__lte=timezone.now()).first()
            if n is None:
                continue
            # Serialize recipient changes with delivery. No automatic redirection of historical alerts.
            org = Organisation.objects.select_for_update().get(pk=n.alert.asset.organisation_id)
            try:
                validate_email(n.recipient)
                allowed = n.recipient == org.alert_email
            except ValidationError:
                allowed = False
            if not allowed:
                n.next_attempt = timezone.now() + timedelta(days=1)
                n.save(update_fields=['next_attempt'])
                report['deferred'] += 1
                continue
            try:
                body, reference = mail_content(n.alert.asset.public_id, n.alert_id, n.pk, n.alert.severity)
                message = EmailMessage('DataManOne security alert', body, settings.DEFAULT_FROM_EMAIL,
                                       [n.recipient], headers={'Message-ID': reference})
                if message.send(fail_silently=False) != 1:
                    raise RuntimeError('Email not accepted')
            except Exception:
                n.attempts = min(n.attempts + 1, 2147483647)
                n.next_attempt = timezone.now() + timedelta(minutes=retry_minutes(n.attempts))
                n.save(update_fields=['attempts', 'next_attempt'])
                report['retrying'] += 1
            else:
                n.sent_at = timezone.now()
                n.save(update_fields=['sent_at'])
                report['sent'] += 1
    return report
