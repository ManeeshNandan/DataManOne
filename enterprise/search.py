"""Tenant-scoped ClickHouse mirror search. PostgreSQL remains authoritative."""
import os,json,ssl,base64
from urllib.parse import urlsplit,urlencode
from urllib.request import Request,build_opener,ProxyHandler,HTTPSHandler
from .sinks import NoRedirect

def search(org_id,text='',limit=100):
    if type(org_id) is not int or org_id<1 or type(limit) is not int or not 1<=limit<=500 or not isinstance(text,str) or len(text)>128:raise ValueError('Invalid search')
    url=os.environ['DMO_CH_URL'];u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError('Verified HTTPS required')
    # Keep all dynamic values in ClickHouse typed parameters. Do not search raw JSON credentials.
    query="""SELECT event_id, JSONExtractString(payload,'occurred_at') AS occurred_at,
       JSONExtractString(payload,'asset_id') AS asset_id, JSONExtractString(payload,'database') AS database,
       JSONExtractString(payload,'db_user') AS db_user,JSONExtractString(payload,'operation') AS operation,
       JSONExtractString(payload,'object_name') AS object_name,JSONExtractString(payload,'status') AS status
       FROM datamanone.audit_events FINAL WHERE organisation_id={org:UInt64}
       AND ({q:String}='' OR positionCaseInsensitiveUTF8(concat(database,' ',db_user,' ',operation,' ',object_name),{q:String})>0)
       ORDER BY occurred_at DESC,event_id DESC LIMIT {limit:UInt32} FORMAT JSONEachRow"""
    params={'param_org':org_id,'param_q':text,'param_limit':limit,'max_execution_time':15,'max_result_bytes':2000000}
    # POST fixed query; reader identity must have SELECT only.
    auth=base64.b64encode((os.environ['DMO_CH_READ_USER']+':'+os.environ['DMO_CH_READ_PASSWORD']).encode()).decode()
    req=Request(url.rstrip('/')+'/?'+urlencode(params),data=query.encode(),headers={'Authorization':'Basic '+auth},method='POST')
    with build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=os.getenv('DMO_CH_CA') or None)),NoRedirect()).open(req,timeout=20) as r:body=r.read(2*1024*1024+1)
    if len(body)>2*1024*1024:raise ValueError('Too much data')
    return [json.loads(line) for line in body.splitlines()]
