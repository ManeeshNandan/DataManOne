"""Outbound delivery. Destinations configured only by deployment administrators.
At-least-once delivery; consumers must deduplicate by stable event_id.
"""
import os,json,ssl,socket,base64
from urllib.parse import urlsplit,urlencode
from urllib.request import Request,build_opener,ProxyHandler,HTTPSHandler,HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def configured():
    names=tuple(dict.fromkeys(x.strip() for x in os.getenv('DMO_SINKS','').split(',') if x.strip()))
    if set(names)-{'clickhouse','kafka','syslog'}:raise ValueError('Unknown delivery sink')
    return names

def body(event):
    return {'event_id':f'{event.asset.public_id}:{event.source_id}','organisation_id':event.asset.organisation_id,'asset_id':str(event.asset.public_id),'occurred_at':event.occurred_at.isoformat(),'database':event.database,'db_user':event.db_user,'operation':event.operation,'object_name':event.object_name,'status':event.status,'rows':event.rows,'risk':event.risk}

def clickhouse(payload):
    base=os.environ['DMO_CH_URL'];u=urlsplit(base)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError('ClickHouse HTTPS endpoint required')
    q='INSERT INTO datamanone.audit_events FORMAT JSONEachRow'
    auth=base64.b64encode((os.environ['DMO_CH_USER']+':'+os.environ['DMO_CH_PASSWORD']).encode()).decode()
    req=Request(base.rstrip('/')+'/?'+urlencode({'query':q}),data=(json.dumps({'event_id':payload['event_id'],'organisation_id':payload['organisation_id'],'payload':json.dumps(payload,separators=(',',':'))})+'\n').encode(),headers={'Authorization':'Basic '+auth,'Content-Type':'application/x-ndjson'},method='POST')
    with build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=os.getenv('DMO_CH_CA') or None)),NoRedirect()).open(req,timeout=10) as r:r.read(4096)

def kafka(payload):
    from confluent_kafka import Producer
    config={'bootstrap.servers':os.environ['DMO_KAFKA_BROKERS'],'security.protocol':'SSL','ssl.ca.location':os.environ['DMO_KAFKA_CA'],'ssl.certificate.location':os.environ['DMO_KAFKA_CERT'],'ssl.key.location':os.environ['DMO_KAFKA_KEY'],'enable.idempotence':True,'acks':'all','enable.ssl.certificate.verification':True,'ssl.endpoint.identification.algorithm':'https','message.timeout.ms':10000,'socket.timeout.ms':5000}
    producer=Producer(config)
    topic=os.getenv('DMO_KAFKA_TOPIC','datamanone.audit')
    acknowledgements=[]
    def acknowledged(err,msg):
        acknowledgements.append(err is None and msg is not None and msg.topic()==topic
                                and msg.partition()>=0 and msg.offset()>=0)
    producer.produce(topic,key=payload['event_id'],value=json.dumps(payload),callback=acknowledged)
    if producer.flush(12)!=0 or acknowledgements!=[True]:
        raise RuntimeError('Kafka delivery not acknowledged')

def syslog(payload):
    host=os.environ['DMO_SYSLOG_HOST'];port=int(os.getenv('DMO_SYSLOG_PORT','6514'))
    ctx=ssl.create_default_context(cafile=os.getenv('DMO_SYSLOG_CA') or None)
    # RFC 5424 envelope with RFC 5425 octet-counted TLS transport.
    msg=('<134>1 '+payload['occurred_at']+' - DataManOne - AUDIT - '+json.dumps(payload,ensure_ascii=True,separators=(',',':'))).encode()
    with socket.create_connection((host,port),timeout=10) as raw:
        with ctx.wrap_socket(raw,server_hostname=host) as secure:secure.sendall(str(len(msg)).encode()+b' '+msg)

def deliver(sink,payload):
    if sink not in configured():raise ValueError('Sink disabled; delivery retained')
    {'clickhouse':clickhouse,'kafka':kafka,'syslog':syslog}[sink](payload)
