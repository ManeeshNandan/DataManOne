"""Synthetic, in-process normalization benchmark; no DB or network I/O."""
import argparse
import json
import time
from engine.events import normalize


def benchmark(count):
    if not 1 <= count <= 1000000:
        raise ValueError('Choose 1–1,000,000 synthetic events')
    item = {'source_id': '00000000-0000-4000-8000-000000000001', 'occurred_at': '2026-01-01T00:00:00Z', 'operation': 'SELECT', 'database': 'synthetic', 'object_name': 'public.example', 'db_user': 'synthetic', 'rows': 10, 'client_ip': '127.0.0.1'}
    start = time.perf_counter()
    for _ in range(count):
        normalize(item)
    seconds = time.perf_counter() - start
    return {'scope': 'single-process event normalization only; excludes ingestion, database, detection, networking and persistence', 'events': count, 'seconds': round(seconds, 6), 'events_per_second': round(count / max(seconds, 1e-9), 2)}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--count', type=int, default=100000)
    print(json.dumps(benchmark(parser.parse_args().count), indent=2))
