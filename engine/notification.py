"""Privacy-preserving notification contracts, without framework dependencies."""
import hashlib
import uuid


def retry_minutes(attempts):
    if type(attempts) is not int or attempts < 1:
        raise ValueError('Invalid notification attempt count')
    return min(1440, 2 ** min(attempts, 11))


def mail_content(asset_id, alert_id, notification_id, severity):
    asset = uuid.UUID(str(asset_id))
    if severity not in ('low', 'medium', 'high', 'critical') or any(type(n) is not int or n < 1 for n in (alert_id, notification_id)):
        raise ValueError('Invalid alert reference')
    digest = hashlib.sha256(f'{asset}:{alert_id}:{notification_id}'.encode('ascii')).hexdigest()
    return (f'Severity: {severity}\nAlert reference: {alert_id}\nSign in to investigate.',
            f'<dmo-{digest}@datamanone.invalid>')


def transport_allowed(debug, backend, starttls, implicit_tls):
    if backend == 'django.core.mail.backends.smtp.EmailBackend':
        return type(starttls) is bool and type(implicit_tls) is bool and starttls != implicit_tls
    return debug is True and backend in ('django.core.mail.backends.console.EmailBackend',
                                         'django.core.mail.backends.locmem.EmailBackend')
