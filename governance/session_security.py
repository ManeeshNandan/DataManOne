"""MFA assurance is bound to the current login and a bounded session age."""
import time

MFA_MAX_AGE = 3600

def invalidate(session):
    for key in ('dmo_mfa_user', 'dmo_mfa_at'):
        session.pop(key, None)

def verified(session, user_id, now=None):
    now = int(time.time() if now is None else now)
    stamp = session.get('dmo_mfa_at')
    return (session.get('dmo_mfa_user') == str(user_id) and type(stamp) is int
            and 0 <= now - stamp < MFA_MAX_AGE)

def mark_verified(session, user_id, now=None):
    session['dmo_mfa_user'] = str(user_id)
    session['dmo_mfa_at'] = int(time.time() if now is None else now)

def clear_on_login(sender, request, user, **kwargs):
    if request is not None:
        invalidate(request.session)
