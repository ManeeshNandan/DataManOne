"""Bounded native audit polling, fixed projections, UTC windows, retry-safe IDs.
No raw SQL/binds exported. Run from a dedicated audit-reader host with restricted credentials.
"""
import argparse,json,os,uuid,time,re
from datetime import datetime,timedelta,timezone
from pathlib import Path
from agent.collector import Client
from agent.enterprise_parsers import adapt


def utc(v):
    d=datetime.fromisoformat(v.replace('Z','+00:00')) if isinstance(v,str) else v
    if d.tzinfo is None:raise ValueError('Offset required')
    return d.astimezone(timezone.utc)


def make_event(kind,row,source):
    # Identifiers must be stable across overlapping windows and restarts.
    keys={'oracle-json':('DBID','INSTANCE_ID','SESSIONID','ENTRY_ID','STATEMENT_ID','EVENT_TIMESTAMP_UTC'), 'sqlserver-json':('file_name','audit_file_offset','sequence_number','event_time'), 'clickhouse-json':('query_id','event_time','type','hostname')}
    values=[str(row[k]) for k in keys[kind]]
    if kind=='oracle-json':
        from agent.oracle_audit import validate_identity
        validate_identity(row)
    if kind=='sqlserver-json' and 'sequence_group_id' in row:
        group=row['sequence_group_id']
        if not isinstance(group,str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,85}',group) or not int(group,16):
            raise ValueError('Missing or invalid SQL Server audit sequence group')
        values.extend(['sequence-group-v2',group.lower()])
    uid=str(uuid.uuid5(uuid.NAMESPACE_URL,json.dumps([source,kind,values],separators=(',',':'))))
    return adapt(kind,row,uid)


def sqlserver(start,end,limit):
    import pyodbc
    query="""SELECT TOP (?) event_time, sequence_number, file_name, audit_file_offset,
    CONVERT(varchar(170),sequence_group_id,2) AS sequence_group_id,
    session_server_principal_name,server_principal_name,database_name,schema_name,object_name,
    succeeded,session_id,CASE RTRIM(action_id) WHEN 'SL' THEN 'SELECT' WHEN 'IN' THEN 'INSERT' WHEN 'UP' THEN 'UPDATE' WHEN 'DL' THEN 'DELETE' WHEN 'LGIS' THEN 'LOGIN' WHEN 'LGIF' THEN 'LOGIN' ELSE 'UNKNOWN' END AS action_name
    FROM sys.fn_get_audit_file(?,DEFAULT,DEFAULT) WHERE event_time>=? AND event_time<?
    ORDER BY event_time,file_name,audit_file_offset,sequence_group_id,sequence_number"""
    # DSN must use encryption and verify the server certificate; provision it outside DataManOne.
    connection=pyodbc.connect(os.environ['DMO_SQLSERVER_DSN'],timeout=5,autocommit=True)
    try:
        connection.timeout=30;cur=connection.cursor();cur.execute(query,limit,os.environ['DMO_SQLSERVER_AUDIT_GLOB'],start.replace(tzinfo=None),end.replace(tzinfo=None));names=[c[0] for c in cur.description];rows=[]
        for row in cur.fetchall():
            item=dict(zip(names,row));item['event_time']=item['event_time'].replace(tzinfo=timezone.utc).isoformat();item['succeeded']=bool(item['succeeded']) if type(item['succeeded']) in (bool,int) and item['succeeded'] in (0,1) else None;rows.append(item)
        return rows
    finally:connection.close()


def oracle(start,end,limit):
    import oracledb
    from agent.oracle_audit import oracle_driver_timestamp
    # Use TCPS with certificate validation, wallet where required; no default credentials.
    query="""SELECT DBID, INSTANCE_ID, SESSIONID, ENTRY_ID, STATEMENT_ID, EVENT_TIMESTAMP_UTC,
      DBUSERNAME, ACTION_NAME, OBJECT_SCHEMA, OBJECT_NAME, RETURN_CODE, CLIENT_PROGRAM_NAME
      FROM UNIFIED_AUDIT_TRAIL WHERE EVENT_TIMESTAMP_UTC>=:start_time AND EVENT_TIMESTAMP_UTC<:end_time
      ORDER BY EVENT_TIMESTAMP_UTC,DBID,INSTANCE_ID,SESSIONID,ENTRY_ID,STATEMENT_ID FETCH FIRST :max_rows ROWS ONLY"""
    with oracledb.connect(user=os.environ['DMO_ORACLE_USER'],password=os.environ['DMO_ORACLE_PASSWORD'],dsn=os.environ['DMO_ORACLE_DSN']) as conn:
        conn.call_timeout=30000
        with conn.cursor() as cur:
            cur.execute(query,start_time=start.replace(tzinfo=None),end_time=end.replace(tzinfo=None),max_rows=limit);names=[c[0] for c in cur.description];rows=[]
            for row in cur.fetchall():
                item=dict(zip(names,row));item['EVENT_TIMESTAMP_UTC']=oracle_driver_timestamp(item['EVENT_TIMESTAMP_UTC']);rows.append(item)
            return rows


def clickhouse(start,end,limit):
    from urllib.parse import urlsplit,urlencode
    from urllib.request import Request,build_opener,HTTPSHandler,ProxyHandler
    import base64,ssl
    from agent.collector import NoRedirect
    url=os.environ['DMO_SOURCE_CH_URL'];u=urlsplit(url)
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError('Verified HTTPS required')
    query="""SELECT hostName() AS hostname, query_id, concat(formatDateTime(event_time_microseconds,'%Y-%m-%dT%H:%i:%S', 'UTC'),'.',leftPad(toString(toUnixTimestamp64Micro(event_time_microseconds)%1000000),6,'0'),'Z') AS event_time,
      toString(type) AS type,user,current_database,query_kind,toString(address) AS address,result_rows
      FROM system.query_log WHERE event_time_microseconds >= {start:DateTime64(6,'UTC')} AND event_time_microseconds < {end:DateTime64(6,'UTC')}
      AND type IN ('QueryFinish','ExceptionBeforeStart','ExceptionWhileProcessing') ORDER BY event_time_microseconds,query_id LIMIT {limit:UInt32} FORMAT JSONEachRow"""
    params={'query':query,'param_start':start.strftime('%Y-%m-%d %H:%M:%S.%f'),'param_end':end.strftime('%Y-%m-%d %H:%M:%S.%f'),'param_limit':limit}
    auth=base64.b64encode((os.environ['DMO_SOURCE_CH_USER']+':'+os.environ['DMO_SOURCE_CH_PASSWORD']).encode()).decode()
    req=Request(url.rstrip('/')+'/?'+urlencode(params),headers={'Authorization':'Basic '+auth})
    with build_opener(ProxyHandler({}),HTTPSHandler(context=ssl.create_default_context(cafile=os.getenv('DMO_SOURCE_CH_CA') or None)),NoRedirect()).open(req,timeout=30) as response:
        result=response.read(20*1024*1024+1)
    if len(result)>20*1024*1024:raise ValueError('Audit result too large; narrow window')
    from engine.strict_json import decode
    return [decode(x, max_bytes=1024*1024) for x in result.splitlines()]

POLLERS={'oracle-json':oracle,'sqlserver-json':sqlserver,'clickhouse-json':clickhouse}


def poll_window(client,kind,source,start,end,limit=5000,reader=None):
    if kind not in POLLERS or not start<end or not 1<=limit<=10000:raise ValueError('Invalid window')
    rows=(reader or POLLERS[kind])(start,end,limit+1)
    if len(rows)>limit:raise OverflowError('Window too busy; shorten window without advancing checkpoint')
    events=[make_event(kind,r,source) for r in rows];events=[e for e in events if e]
    if kind in ('sqlserver-json','oracle-json') and len({e['source_id'] for e in events})!=len(events):
        raise ValueError('Ambiguous native audit identity; checkpoint unchanged')
    for i in range(0,len(events),200):
        batch=events[i:i+200];result=client.send('events',batch)
        from agent.ack import validate_ack
        validate_ack(result,len(batch))
    return len(events)


def main():
    p=argparse.ArgumentParser();p.add_argument('--kind',choices=POLLERS,required=True);p.add_argument('--source',required=True,help='Stable, unique source label per database audit stream');p.add_argument('--checkpoint',required=True);p.add_argument('--start',required=True,help='Initial offset-aware ISO timestamp');p.add_argument('--window',type=int,default=60);p.add_argument('--lag',type=int,default=120);p.add_argument('--overlap',type=int,default=30);p.add_argument('--server',default=os.getenv('DMO_SERVER','https://localhost'));p.add_argument('--ca');p.add_argument('--allow-local-http',action='store_true');p.add_argument('--once',action='store_true');a=p.parse_args()
    if not 1<=a.window<=3600 or not 0<=a.overlap<=3600 or a.lag<0:p.error('Invalid timing')
    cp=Path(a.checkpoint);cursor=utc(a.start)
    if cp.exists():
        saved=json.loads(cp.read_text());
        if saved['source']!=a.source or saved['kind']!=a.kind:p.error('Checkpoint source mismatch')
        cursor=utc(saved['cursor'])
    client=Client(a.server,os.environ['DMO_AGENT_TOKEN'],a.allow_local_http,a.ca)
    while True:
        ceiling=datetime.now(timezone.utc)-timedelta(seconds=a.lag)
        end=min(cursor+timedelta(seconds=a.window),ceiling)
        if end>cursor:
            try:
                n=poll_window(client,a.kind,a.source,cursor-timedelta(seconds=a.overlap),end);temp=cp.with_suffix(cp.suffix+'.tmp')
                fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
                with os.fdopen(fd,'w') as f:json.dump({'source':a.source,'kind':a.kind,'cursor':end.isoformat()},f);f.flush();os.fsync(f.fileno())
                os.replace(temp,cp);cursor=end;print(f'Delivered {n} events',flush=True)
            except Exception as e:
                print('Polling stopped; checkpoint unchanged: '+type(e).__name__,flush=True);return 1
        if a.once:return 0
        if end>=ceiling:time.sleep(10)
if __name__=='__main__':raise SystemExit(main())
