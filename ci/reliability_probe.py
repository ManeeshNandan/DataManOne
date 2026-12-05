"""Bounded synthetic workload for the disposable GitHub-hosted native lab only."""
import argparse
import json
import os
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from agent.ack import validate_ack
from agent.collector import Client
from operations.ingestion_benchmark import stats


def event(database, index):
    return {'source_id': str(uuid.uuid4()), 'occurred_at': datetime.now(timezone.utc).isoformat(),
            'database': database, 'operation': 'SELECT', 'object_name': f'public.probe_{index}'}


def seed(path):
    with Path(path).open('x', encoding='utf-8') as stream:
        for index in range(250):
            stream.write(json.dumps(event('dmo_ci_outage', index)) + '\n')


def pending(path, expected):
    from contextlib import closing
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        count = db.execute('SELECT count(*) FROM queue').fetchone()[0]
    if count != expected:
        raise RuntimeError('Durable spool count mismatch')
    print(f'Spool pending count verified: {count}')


def sustained(path):
    token = os.environ['DMO_AGENT_TOKEN']
    def send(batch, expected):
        client = Client('https://127.0.0.1', token, ca='/etc/ssl/certs/dmo-ci-root.pem')
        start = time.monotonic()
        if validate_ack(client.send('events', batch), len(batch)) != expected:
            raise RuntimeError('Unexpected ingestion acknowledgement')
        return time.monotonic() - start
    latencies = []
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=4) as pool:
        for round_no in range(30):
            batches = [[event('dmo_ci_sustained', round_no * 400 + client * 100 + n)
                        for n in range(100)] for client in range(4)]
            latencies.extend(pool.map(lambda batch: send(batch, (100, 0)), batches))
            if round_no < 29:
                time.sleep(4)
        # Replay the final round only, preserving its source IDs.
        list(pool.map(lambda batch: send(batch, (0, 100)), batches))
    elapsed = time.monotonic() - start
    report = {'unique_events': 12000, 'replayed_events': 400, 'concurrent_clients': 4,
              'elapsed_seconds_including_pacing_and_replay': round(elapsed, 3),
              'batch_latency': stats(latencies), 'production_capacity_verified': False}
    with Path(path).open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
    print('Paced workload and final replay acknowledged')


def main():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise RuntimeError('Disposable hosted CI runner required')
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ('seed', 'pending', 'sustained'):
        p = sub.add_parser(command)
        p.add_argument('path')
        if command == 'pending':
            p.add_argument('expected', type=int)
    args = parser.parse_args()
    if args.command == 'seed': seed(args.path)
    elif args.command == 'pending': pending(args.path, args.expected)
    else: sustained(args.path)


if __name__ == '__main__':
    main()
