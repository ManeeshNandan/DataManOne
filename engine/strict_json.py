"""Bounded, unambiguous JSON decoding for authenticated collector payloads."""
import json
import math


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def _constant(value):
    raise ValueError('Non-finite JSON number')


def decode(payload, max_bytes=2 * 1024 * 1024, max_depth=16, max_nodes=50000):
    if not isinstance(payload, bytes) or len(payload) > max_bytes:
        raise ValueError('Invalid JSON size')
    try:
        result = json.loads(payload.decode('utf-8', errors='strict'),
                            object_pairs_hook=_object, parse_constant=_constant)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError('Invalid JSON encoding or nesting') from exc
    stack = [(result, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if depth > max_depth or nodes > max_nodes:
            raise ValueError('JSON complexity limit exceeded')
        if isinstance(value, str) and any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise ValueError('Invalid Unicode scalar')
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError('Non-finite JSON number')
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
            stack.extend((k, depth + 1) for k in value.keys())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
    return result
