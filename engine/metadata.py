"""Bounded database metadata validation shared by collectors and server."""


def text(value, limit, *, required=False):
    if (not isinstance(value, str) or len(value) > limit or (required and not value)
            or any(ord(c) < 32 or 127 <= ord(c) <= 159 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise ValueError('Invalid metadata text')
    return value


def inventory_payload(payload):
    if not isinstance(payload, dict) or set(payload) - {'database', 'columns', 'settings'}:
        raise ValueError('Invalid inventory fields')
    database = text(payload.get('database', ''), 128)
    columns = payload.get('columns', [])
    settings = payload.get('settings', {})
    if not isinstance(columns, list) or len(columns) > 5000 or not isinstance(settings, dict):
        raise ValueError('Invalid inventory')
    seen = set()
    for column in columns:
        if not isinstance(column, dict) or set(column) != {'table', 'column'}:
            raise ValueError('Invalid column')
        key = (text(column['table'], 255, required=True), text(column['column'], 128, required=True))
        if key in seen:
            raise ValueError('Duplicate inventory column')
        seen.add(key)
    if set(settings) - {'ssl', 'log_connections', 'log_disconnections', 'shared_preload_libraries'}:
        raise ValueError('Invalid settings')
    for value in settings.values():
        text(value, 200)
    return database, columns, settings
