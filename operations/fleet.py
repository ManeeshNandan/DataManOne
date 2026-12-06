"""Collector health classification shared by the tenant-scoped fleet list."""
from datetime import timedelta

WINDOW = timedelta(minutes=5)
STATES = ('recent', 'stale', 'never_seen', 'suspended', 'asset_disabled')


def collector_state(active, asset_active, last_seen, now):
    if not active:
        return 'suspended'
    if not asset_active:
        return 'asset_disabled'
    if last_seen is None:
        return 'never_seen'
    return 'recent' if now-WINDOW <= last_seen <= now else 'stale'


def filter_state(query, state, now):
    if not state:
        return query
    if state not in STATES:
        raise ValueError('Invalid collector state')
    if state == 'suspended':
        return query.filter(active=False)
    if state == 'asset_disabled':
        return query.filter(active=True, asset__active=False)
    query = query.filter(active=True, asset__active=True)
    if state == 'never_seen':
        return query.filter(last_seen__isnull=True)
    if state == 'recent':
        return query.filter(last_seen__gte=now-WINDOW, last_seen__lte=now)
    from django.db.models import Q
    return query.filter(Q(last_seen__lt=now-WINDOW) | Q(last_seen__gt=now))
