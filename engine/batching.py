"""Batch by the exact JSON encoding used by the HTTPS collector."""
import json

MAX_BODY = 2 * 1024 * 1024


def encode(value):
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode('utf-8')


def fit_prefix(items, *, max_bytes=MAX_BODY, max_items=200):
    """Return a nonempty prefix if possible; never skip an oversized first item."""
    if not 3 <= max_bytes <= MAX_BODY or not 1 <= max_items <= 500:
        raise ValueError('Invalid batch limits')
    result = []
    used = 2  # brackets
    for item in items:
        if len(result) == max_items:
            break
        size = len(encode(item)) + bool(result)
        if used + size > max_bytes:
            if not result:
                raise ValueError('Single event exceeds the configured body limit')
            break
        result.append(item)
        used += size
    return result
