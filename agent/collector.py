"""Read-only file collector with durable SQLite spool and offset checkpoints."""
import argparse, csv, glob, hashlib, json, os, sqlite3, ssl, sys, time, uuid
from pathlib import Path
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler
from urllib.parse import urlsplit
from agent.parsers import parse
from agent.enterprise_parsers import FORMATS
from engine.batching import encode, fit_prefix
from engine.strict_json import decode as strict_decode

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

class Client:
    def __init__(self, base, token, allow_http=False, ca=None):
        u=urlsplit(base)
        if u.scheme!='https' and not (allow_http and u.scheme=='http' and u.hostname in ('localhost','127.0.0.1','::1')): raise ValueError('HTTPS required, except explicit loopback development')
        if not u.hostname or u.username or u.password or u.query or u.fragment: raise ValueError('Invalid server URL')
        if not token: raise ValueError('DMO_AGENT_TOKEN is required')
        self.base=base.rstrip('/'); self.token=token
        context=ssl.create_default_context(cafile=ca)
        if os.getenv('DMO_AGENT_CERT'): context.load_cert_chain(os.environ['DMO_AGENT_CERT'],os.environ['DMO_AGENT_KEY'])
        self.opener=build_opener(ProxyHandler({}),HTTPSHandler(context=context),NoRedirect())
    def send(self,kind,body):
        data=encode(body)
        req=Request(self.base+'/api/v1/collector/'+kind+'/',data=data,headers={'Content-Type':'application/json','Authorization':'Bearer '+self.token},method='POST')
        with self.opener.open(req,timeout=30) as response:
            raw=response.read(65537)
            if len(raw)>65536: raise ValueError("Collector acknowledgement too large")
            return strict_decode(raw, max_bytes=65536)

class Spool:
    def __init__(self,path):
        path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
        if os.name=='posix': os.umask(0o077)
        self.db=sqlite3.connect(path)
        self.db.executescript('CREATE TABLE IF NOT EXISTS checkpoint (identity TEXT PRIMARY KEY, offset INTEGER NOT NULL, prefix TEXT NOT NULL); CREATE TABLE IF NOT EXISTS queue (id TEXT PRIMARY KEY, payload TEXT NOT NULL);')
    def capture(self,path,fmt,limit=5000,max_pending=100000):
        count=bad=0
        with open(path,'rb') as f:
            stat=os.fstat(f.fileno()); identity=f'{stat.st_dev}:{stat.st_ino}'
            saved=self.db.execute('SELECT offset,prefix FROM checkpoint WHERE identity=?',(identity,)).fetchone()
            offset=saved[0] if saved else 0
            # Detect truncation/replacement using a stable first-record hash when available.
            first=f.readline(1024*1024+1)
            if not first.endswith(b'\n'): return (0,0)
            prefix=hashlib.sha256(first).hexdigest()
            if saved and (stat.st_size<offset or saved[1]!=prefix): offset=0
            f.seek(offset)
            pending=self.db.execute('SELECT count(*) FROM queue').fetchone()[0]
            with self.db:
                for _ in range(limit):
                    if pending>=max_pending: break
                    start=f.tell(); raw=f.readline(1024*1024+1)
                    if not raw: break
                    if len(raw)>1024*1024 and not raw.endswith(b'\n'):
                        # Stop rather than silently discarding a very large or partial line.
                        print('Oversized log record; rotate or normalize log before resuming',file=sys.stderr); break
                    if not raw.endswith(b'\n'): break
                    uid=str(uuid.uuid5(uuid.NAMESPACE_OID,f'{identity}:{prefix}:{start}:{hashlib.sha256(raw).hexdigest()}'))
                    try: event=parse(raw.decode('utf-8'),fmt,uid)
                    except (ValueError,TypeError,KeyError,UnicodeError,OverflowError,AttributeError,StopIteration,csv.Error):
                        event=None; bad+=1
                    if event:
                        self.db.execute('INSERT OR IGNORE INTO queue VALUES (?,?)',(uid,json.dumps(event))); pending+=1; count+=1
                    offset=f.tell()
                self.db.execute('INSERT INTO checkpoint VALUES (?,?,?) ON CONFLICT(identity) DO UPDATE SET offset=excluded.offset,prefix=excluded.prefix',(identity,offset,prefix))
        return count,bad
    def flush(self,client):
        items=self.db.execute('SELECT id,payload FROM queue ORDER BY rowid LIMIT 200').fetchall()
        if not items: return 0
        batch=fit_prefix(json.loads(p) for _,p in items)
        items=items[:len(batch)]
        result=client.send('events',batch)
        from agent.ack import validate_ack
        validate_ack(result,len(items))
        with self.db: self.db.executemany('DELETE FROM queue WHERE id=?',[(i,) for i,_ in items])
        return len(items)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--server',default=os.getenv('DMO_SERVER','http://127.0.0.1:8000')); p.add_argument('--logs',required=True,help='File path or quoted glob'); p.add_argument('--format',choices=['pg-json','pg-csv','mysql-json','mysql-general-json','mongo-profile-json','mariadb-utc-csv','normalized',*FORMATS],default='pg-json'); p.add_argument('--spool',default='agent-spool.sqlite3'); p.add_argument('--interval',type=int,default=10); p.add_argument('--allow-local-http',action='store_true'); p.add_argument('--ca'); p.add_argument('--once',action='store_true'); p.add_argument('--kafka',action='store_true',help='Send events to a dedicated TLS Kafka ingress topic'); args=p.parse_args()
    if args.interval<1: p.error('Interval must be positive')
    client=Client(args.server,os.getenv('DMO_AGENT_TOKEN',''),args.allow_local_http,args.ca); spool=Spool(args.spool)
    if args.kafka:
        from agent.kafka_client import KafkaClient
        client=KafkaClient(client)
    while True:
        try:
            for path in sorted(glob.glob(args.logs),key=os.path.getmtime):
                n,bad=spool.capture(path,args.format)
                if n or bad: print(f'Captured {n}; rejected {bad}',flush=True)
            while spool.flush(client): pass
            client.send('heartbeat',{})
        except Exception as e:
            # Do not include URLs, SQL, HTTP bodies or credentials in collector logs.
            print(f'Collector error: {type(e).__name__}; queue retained',file=sys.stderr,flush=True)
            if args.once: return 1
        if args.once: return 0
        time.sleep(args.interval)

if __name__=='__main__': sys.exit(main())
