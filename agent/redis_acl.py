"""Redis 7+ ACL denial telemetry only, not a general command audit log."""
import argparse,os,json,uuid,time
from datetime import datetime,timezone
from agent.collector import Client

def adapt_acl(row,source):
    # Do not forward object, arguments or raw client-info (can contain sensitive values).
    def get(k):return row.get(k,row.get(k.encode()))
    def text(v):return v.decode() if isinstance(v,bytes) else str(v or '')
    created=get('timestamp-created');updated=get('timestamp-last-updated');entry=get('entry-id')
    if created is None or updated is None or entry is None:raise ValueError('Redis 7+ ACL metadata required')
    stamp=datetime.fromtimestamp(int(updated)/1000,timezone.utc).isoformat()
    identity=str(uuid.uuid5(uuid.NAMESPACE_URL,json.dumps([source,str(entry),str(created),str(updated),str(get('count'))])))
    return {'source_id':identity,'occurred_at':stamp,'db_user':text(get('username'))[:128],'operation':'LOGIN' if text(get('reason'))=='auth' else 'UNKNOWN','status':'failed','app':'Redis ACL LOG'}

def main():
    import redis
    p=argparse.ArgumentParser();p.add_argument('--server',default=os.getenv('DMO_SERVER','https://localhost'));p.add_argument('--source',required=True);p.add_argument('--ca');p.add_argument('--allow-local-http',action='store_true');p.add_argument('--interval',type=int,default=0);a=p.parse_args()
    if a.interval<0 or 0<a.interval<5:p.error('Use 0 or at least 5 seconds')
    url=os.environ['DMO_REDIS_SOURCE_URL'];
    if not url.startswith('rediss://'):p.error('Verified TLS Redis endpoint required')
    conn=redis.Redis.from_url(url,ssl_cert_reqs='required',ssl_check_hostname=True,ssl_ca_certs=os.getenv('DMO_REDIS_SOURCE_CA') or None,socket_timeout=5,socket_connect_timeout=5)
    client=Client(a.server,os.environ['DMO_AGENT_TOKEN'],a.allow_local_http,a.ca)
    while True:
        try:
            # ACL LOG aggregates entries; repeated denials may be coalesced. Never reset the audit log.
            events=[adapt_acl(row,a.source) for row in conn.acl_log(count=128)]
            if events:
                result=client.send('events',events)
                from agent.ack import validate_ack
                validate_ack(result,len(events))
            client.send('heartbeat',{});print('Redis ACL denial snapshot submitted.')
        except Exception as e:
            print('Redis polling failed: '+type(e).__name__)
            if not a.interval:return 1
        if not a.interval:return 0
        time.sleep(a.interval)
if __name__=='__main__':raise SystemExit(main())
