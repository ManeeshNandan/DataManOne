"""Synthetic ingestion benchmark. Default: real collector + local HTTP + SQLite fixture.
Optional Django mode launches an isolated SQLite lab and exercises the real collector view.
Never targets a user-supplied server or a configured production database.
"""
import argparse
from contextlib import closing
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess  # nosec B404 - local operator or fixed validation commands only
import sys
import tempfile
import threading
import time
import uuid
from agent.collector import Client, Spool
from agent.ack import validate_ack
from engine.events import normalize
from engine.strict_json import decode
from operations.validate_release import lab_environment


def count_check(count):
    if type(count) is not int or not 1 <= count <= 100000:
        raise ValueError('Choose 1–100,000 synthetic events')


def event(i, now):
    return {'source_id': str(uuid.uuid5(uuid.NAMESPACE_OID, f'dmo-rc9:{i}')),
            'occurred_at': (now+timedelta(microseconds=i)).isoformat(),
            'operation': 'SELECT', 'status': 'success', 'database': 'synthetic',
            'db_user': 'benchmark', 'object_name': 'public.synthetic', 'rows': 10}


def stats(times):
    ordered = sorted(times)
    return {f'p{p}_ms': round(1000*ordered[max(0, math.ceil(len(ordered)*p/100)-1)], 3)
            for p in (50, 95, 99)} if ordered else {}


def rate(count, seconds):
    return round(count / max(seconds, 1e-9), 2)


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != '/api/v1/collector/events/' or self.headers.get('Authorization') != 'Bearer synthetic-fixture':
            self.send_error(403); return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 1 <= size <= 2*1024*1024:
                raise ValueError('Invalid size')
            items = decode(self.rfile.read(size))
            if not isinstance(items, list) or not 1 <= len(items) <= 500:
                raise ValueError('Invalid batch')
            ids = [(str(normalize(item)['source_id']),) for item in items]
            with closing(sqlite3.connect(self.server.sink)) as db, db:
                before = db.total_changes
                db.executemany('INSERT OR IGNORE INTO received VALUES (?)', ids)
                accepted = db.total_changes-before
            body = json.dumps({'accepted':accepted,'duplicates':len(ids)-accepted}).encode()
        except (ValueError, TypeError, KeyError, sqlite3.Error):
            self.send_error(400); return
        self.send_response(200); self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)


def fixture_benchmark(count):
    count_check(count)
    with tempfile.TemporaryDirectory(prefix='dmo-bench-') as tmp:
        root=Path(tmp); source=root/'synthetic.jsonl'; sink=root/'sink.sqlite3'
        now=datetime.now(timezone.utc)
        with source.open('w',encoding='utf-8') as f:
            for i in range(count): f.write(json.dumps(event(i,now))+'\n')
        with closing(sqlite3.connect(sink)) as db, db:
            db.execute('CREATE TABLE received (id TEXT PRIMARY KEY)')
        with HTTPServer(('127.0.0.1',0),FixtureHandler) as server:
            server.sink=sink
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                client=Client(f'http://127.0.0.1:{server.server_port}','synthetic-fixture',allow_http=True)
                # Spool sets a process umask; restore it after construction.
                old=os.umask(0o077);os.umask(old)
                try: spool=Spool(root/'spool.sqlite3')
                finally: os.umask(old)
                with closing(spool.db):
                    start=time.perf_counter(); captured=0
                    while captured<count:
                        n,bad=spool.capture(source,'normalized')
                        if bad or not n: raise RuntimeError('Incomplete synthetic capture')
                        captured+=n
                    capture_seconds=time.perf_counter()-start
                    # Keep an exact batch for a real retry against the deduplicating fixture.
                    retry=[json.loads(row[0]) for row in spool.db.execute('SELECT payload FROM queue ORDER BY rowid LIMIT 1')]
                    times=[]; sent=0; start=time.perf_counter()
                    while sent<count:
                        before=time.perf_counter(); n=spool.flush(client)
                        if n<=0: raise RuntimeError('Incomplete synthetic delivery')
                        times.append(time.perf_counter()-before);sent+=n
                    delivery_seconds=time.perf_counter()-start
                    if validate_ack(client.send('events',retry),len(retry))!=(0,len(retry)):
                        raise RuntimeError('Retry was not deduplicated')
                    pending=spool.db.execute('SELECT count(*) FROM queue').fetchone()[0]
                with closing(sqlite3.connect(sink)) as db:
                    stored=db.execute('SELECT count(*) FROM received').fetchone()[0]
                if stored!=count or pending: raise RuntimeError('Benchmark accounting mismatch')
            finally:
                server.shutdown();thread.join(timeout=5)
        return {'scope':'real file collector, durable SQLite spool, local HTTP, normalization and SQLite ID-only fixture; not Django, production TLS, full audit storage or detection',
                'events':count,'stored_unique':stored,'pending':pending,'retry_duplicates':len(retry),'batches':len(times),
                'capture_seconds':round(capture_seconds,6),'delivery_seconds':round(delivery_seconds,6),
                'combined_events_per_second':rate(count,capture_seconds+delivery_seconds),
                'delivery_events_per_second':rate(count,delivery_seconds),'batch_latency':stats(times)}


def django_benchmark(count):
    count_check(count)
    root=Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix='dmo-django-bench-') as tmp:
        env=lab_environment(os.environ,tmp)
        # Child checks the explicit SQLite-only settings before making any writes.
        subprocess.run([sys.executable,'manage.py','migrate','--noinput'],cwd=root,env=env,check=True,timeout=300,stdout=subprocess.DEVNULL)  # nosec B603 - reviewed local argv, no shell
        run=subprocess.run([sys.executable,'-m','operations.ingestion_benchmark','--worker','--count',str(count)],cwd=root,env=env,check=True,timeout=900,capture_output=True,text=True)  # nosec B603 - reviewed local argv, no shell
        return json.loads(run.stdout)


def worker(count):
    count_check(count)
    if os.getenv('DJANGO_SETTINGS_MODULE')!='config.release_test_settings' or not os.getenv('DMO_VALIDATION_DIR') or os.getenv('DMO_DB_HOST'):
        raise RuntimeError('Worker requires isolated SQLite release settings')
    import django
    django.setup()
    from django.conf import settings
    from django.test import Client as DjangoClient
    from django.db import connection
    from dam.models import Organisation, Asset, Agent, Event, Alert
    from dam.services import issue_token, seed_policies
    expected=Path(os.environ['DMO_VALIDATION_DIR'])/'validation.sqlite3'
    if connection.vendor!='sqlite' or Path(settings.DATABASES['default']['NAME']).resolve()!=expected.resolve() or not settings.DEBUG:
        raise RuntimeError('Refusing non-lab database')
    if Organisation.objects.exists(): raise RuntimeError('Benchmark requires a fresh migrated database')
    org=Organisation.objects.create(name='Synthetic benchmark');asset=Asset.objects.create(organisation=org,name='Fixture',engine='postgresql');token,digest=issue_token();Agent.objects.create(asset=asset,name='fixture',token_hash=digest);seed_policies(org)
    client=DjangoClient(); now=datetime.now(timezone.utc)-timedelta(seconds=1); times=[]; accepted=0; query_count=0
    def tally(execute,sql,params,many,context):
        nonlocal query_count
        query_count+=1
        return execute(sql,params,many,context)
    def send(batch):
        response=client.post('/api/v1/collector/events/',json.dumps(batch),content_type='application/json',HTTP_AUTHORIZATION='Bearer '+token)
        if response.status_code!=200: raise RuntimeError(f'Collector HTTP {response.status_code}')
        return validate_ack(response.json(),len(batch))
    start=time.perf_counter()
    with connection.execute_wrapper(tally):
        for offset in range(0,count,200):
            batch=[event(i,now) for i in range(offset,min(offset+200,count))]
            # Include actual policy matches without using real database records.
            if offset==0: batch[0]['rows']=20000
            before=time.perf_counter(); a,d=send(batch);times.append(time.perf_counter()-before)
            if d: raise RuntimeError('Unexpected initial duplicate')
            accepted+=a
    seconds=time.perf_counter()-start
    retry=event(0,now);retry['rows']=20000
    if send([retry])!=(0,1) or Event.objects.count()!=count or accepted!=count or not Alert.objects.exists():
        raise RuntimeError('Django ingestion accounting mismatch')
    return {'scope':'real Django request handling via test client, policies, SQLite ORM writes; excludes network/TLS, concurrency, PostgreSQL and external sinks','events':count,'accepted':accepted,'stored_unique':Event.objects.count(),'alerts':Alert.objects.count(),'retry_duplicates':1,'seconds':round(seconds,6),'events_per_second':rate(count,seconds),'sql_statements':query_count,'batch_latency':stats(times)}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--count',type=int,default=5000);parser.add_argument('--django',action='store_true');parser.add_argument('--worker',action='store_true',help=argparse.SUPPRESS);parser.add_argument('--out')
    args=parser.parse_args()
    if args.worker and (args.django or args.out):parser.error('Invalid worker arguments')
    result=worker(args.count) if args.worker else django_benchmark(args.count) if args.django else fixture_benchmark(args.count)
    text=json.dumps(result,indent=2)+'\n'
    if args.out:
        with Path(args.out).open('x',encoding='utf-8') as f:f.write(text)
    print(text,end='')

if __name__=='__main__': main()
