"""Shared default policy for a single batch's configuration snapshot."""
DEFAULT_OFF = frozenset(('seasonal_volume', 'adaptive_volume', 'online_volume'))


def is_enabled(settings, key):
    return settings.get(key, key not in DEFAULT_OFF)
