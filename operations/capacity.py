"""Read-only storage-growth arithmetic for bounded native qualification evidence."""
import argparse
import json
from pathlib import Path
from engine.strict_json import decode

FIELDS = {'events', 'event_bytes', 'database_bytes', 'wal_position'}


def measure(before, after, expected_events):
    if type(expected_events) is not int or not 1 <= expected_events <= 1000000:
        raise ValueError('Invalid event count')
    for sample in (before, after):
        if not isinstance(sample, dict) or set(sample) != FIELDS or any(type(v) is not int or v < 0 or v >= 2**63 for v in sample.values()):
            raise ValueError('Invalid capacity snapshot')
        if sample['event_bytes'] > sample['database_bytes']:
            raise ValueError('Invalid relation size')
    delta = {k: after[k] - before[k] for k in FIELDS}
    if delta['events'] != expected_events or delta['event_bytes'] < 0 or delta['wal_position'] < 0:
        raise ValueError('Capacity sample count or monotonic position mismatch')
    # Database allocation may decrease due to unrelated maintenance; report signed delta.
    return {'before': before, 'after': after, 'unique_events': expected_events,
            'event_relation_growth_bytes': delta['event_bytes'],
            'database_growth_bytes': delta['database_bytes'], 'wal_position_growth_bytes': delta['wal_position'],
            'observed_event_relation_bytes_per_event': round(delta['event_bytes'] / expected_events, 3),
            'production_capacity_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--events', type=int, required=True)
    args = parser.parse_args()
    def read(path):
        with Path(path).open('rb') as stream:
            return decode(stream.read(4097), max_bytes=4096)
    report = measure(read(args.before), read(args.after), args.events)
    with Path(args.out).open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
    print('Storage growth evidence recorded; not production sizing')


if __name__ == '__main__':
    main()
