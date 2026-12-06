"""One canonical v1 WORM event projection shared by archive and purge paths."""
import json
from django.core.serializers.json import DjangoJSONEncoder

FIELDS = ('id', 'source_id', 'occurred_at', 'received_at', 'database', 'db_user', 'app', 'client_ip', 'session', 'operation', 'object_name', 'status', 'rows', 'duration_ms', 'fingerprint', 'risk')


def event_record(event):
    row = {**{field: getattr(event, field) for field in FIELDS}, 'asset_id': event.asset.public_id}
    return json.loads(json.dumps(row, cls=DjangoJSONEncoder, allow_nan=False))
