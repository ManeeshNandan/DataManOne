"""Four-collector unpaced HTTPS load in the disposable hosted native CI lab."""
import json
import os
from pathlib import Path
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from agent.ack import validate_ack
from agent.collector import Client
from operations.burst_capacity import COLLECTORS, EVENTS_PER_COLLECTOR, BATCH_SIZE, source_id, metrics


def run(tokens):
    if (not isinstance(tokens,list) or len(tokens)!=COLLECTORS
            or any(not isinstance(t,str) or not t for t in tokens) or len(set(tokens))!=COLLECTORS):
        raise ValueError('Invalid synthetic collector credentials')
    stamp=datetime.now(timezone.utc).isoformat()
    # All assets intentionally receive identical source UUIDs; isolation is asset-scoped.
    batches=[[{'source_id':str(source_id(i)),'occurred_at':stamp,'database':'dmo_ci_burst',
               'operation':'SELECT','object_name':f'public.burst_{i}'}
              for i in range(offset,offset+BATCH_SIZE)]
             for offset in range(0,EVENTS_PER_COLLECTOR,BATCH_SIZE)]
    def send(token,replay):
        client=Client('https://127.0.0.1',token,ca='/etc/ssl/certs/dmo-ci-root.pem')
        samples=[]
        for batch in (batches[-1:] if replay else batches):
            start=time.monotonic()
            result=validate_ack(client.send('events',batch),len(batch))
            if result!=((0,BATCH_SIZE) if replay else (BATCH_SIZE,0)):
                raise RuntimeError('Multi-asset acknowledgement mismatch')
            samples.append(max(0.001,round((time.monotonic()-start)*1000,3)))
        return samples
    with ThreadPoolExecutor(max_workers=COLLECTORS) as pool:
        start=time.monotonic()
        new=[v for row in pool.map(lambda t:send(t,False),tokens) for v in row]
        new_seconds=max(.001,round(time.monotonic()-start,6))
        start=time.monotonic()
        replay=[v for row in pool.map(lambda t:send(t,True),tokens) for v in row]
        replay_seconds=max(.001,round(time.monotonic()-start,6))
    return metrics(new,replay,new_seconds,replay_seconds)


def main():
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('Disposable hosted CI required')
    with Path(sys.argv[1]).open(encoding='utf-8') as stream:
        tokens=json.load(stream)
    result=run(tokens)
    with Path(sys.argv[2]).open('x',encoding='utf-8') as stream:
        json.dump(result,stream,indent=2)
    print('Four-collector unpaced workload and replay acknowledged')


if __name__=='__main__':
    main()
