"""Explicit tenant-scoped model resets, serialized against training."""
from django.db import transaction
from dam.models import Asset,OnlineBaseline
from dam.services import audit

@transaction.atomic
def reset(org,actor,asset_id):
    asset=Asset.objects.select_for_update(no_key=True).get(organisation=org,public_id=asset_id)
    count,_=OnlineBaseline.objects.filter(asset=asset).delete()
    audit(org,actor,'online_baseline_reset',str(asset.public_id))
    return count
