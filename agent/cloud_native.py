"""Read-only Azure resource-specific audit and GCP structured log adapters.
Run one process per source/checkpoint. Never forward statements or request bodies.
"""
import argparse,json,os,re,time,uuid
from datetime import datetime,timezone,timedelta
from pathlib import Path
from agent.collector import Client
from agent.cloudwatch import checkpoint,FORMATS
from agent.parsers import parse,ip
from engine.events import normalize

AZ_COLUMNS='EventId SequenceNumber EventTime ActionId Succeeded DatabaseName ServerPrincipalName DatabasePrincipalName ClientIp ApplicationName SessionId'.split()
ACTIONS={'SL':'SELECT','IN':'INSERT','UP':'UPDATE','DL':'DELETE','EX':'EXECUTE','LGIS':'LOGIN','LGIF':'LOGIN','LGSD':'LOGOUT','AUSC':'LOGIN','AUFC':'LOGIN'}

def uid(*parts):return str(uuid.uuid5(uuid.NAMESPACE_URL,json.dumps(parts,separators=(',',':'))))
def window(start,end,limit):
    if start.tzinfo is None or end.tzinfo is None or start>=end or not 1<=limit<=50000:raise ValueError('Invalid collection window')

def deliver(events,client,limit):
    counts={'seen':0,'accepted':0,'duplicates':0,'ignored':0};batch=[]
    def flush():
        if not batch:return
        ack=client.send('events',batch);a=ack.get('accepted');d=ack.get('duplicates')
        if type(a) is not int or type(d) is not int or min(a,d)<0 or a+d!=len(batch):raise RuntimeError('Incomplete acknowledgement')
        counts['accepted']+=a;counts['duplicates']+=d;batch.clear()
    for event in events:
        counts['seen']+=1
        if counts['seen']>limit:raise OverflowError('Narrow collection window; checkpoint unchanged')
        if event is None:counts['ignored']+=1;continue
        batch.append(event)
        if len(batch)==200:flush()
    flush();return counts

def azure_collect(sdk,workspace,resource,source,start,end,client,limit=50000):
    window(start,end,limit)
    if not re.fullmatch(r'/[A-Za-z0-9_./()\-]+',resource) or not source:raise ValueError('Invalid resource/source')
    # Restrict resource and project only necessary fields. Never fetch Statement.
    query=f'SQLSecurityAuditEvents | where _ResourceId =~ "{resource}" | where TimeGenerated >= datetime({start.isoformat()}) and TimeGenerated < datetime({end.isoformat()}) | project '+', '.join(AZ_COLUMNS)+f' | take {limit+1}'
    result=sdk.query_workspace(workspace,query,timespan=(start,end))
    status=getattr(result.status,'value',result.status)
    if str(status).lower()!='success':raise RuntimeError('Azure query failed or partial; checkpoint unchanged')
    def events():
        for table in result.tables:
            columns=[getattr(c,'name',c) for c in table.columns]
            if set(columns)!=set(AZ_COLUMNS) or len(columns)!=len(AZ_COLUMNS):raise ValueError('Unexpected Azure schema')
            for values in table.rows:
                if len(values)!=len(columns):raise ValueError('Invalid Azure row')
                r=dict(zip(columns,values));action=str(r['ActionId']).strip();operation=ACTIONS.get(action,'UNKNOWN')
                if not r['EventId'] or r['SequenceNumber'] is None:raise ValueError('Missing event identity')
                status='unknown'
                # Non-login Succeeded means authorization, not necessarily execution.
                if operation=='LOGIN' and type(r['Succeeded']) is bool:status='success' if r['Succeeded'] else 'failed'
                event=normalize(dict(source_id=uid('azure',source,workspace,resource,r['EventId'],r['SequenceNumber']),occurred_at=r['EventTime'],database=r['DatabaseName'] or '',db_user=r['ServerPrincipalName'] or r['DatabasePrincipalName'] or '',app=r['ApplicationName'] or '',client_ip=ip(r['ClientIp']),session=str(r['SessionId'] or ''),operation=operation,status=status))
                event['source_id']=str(event['source_id']);event['occurred_at']=event['occurred_at'].isoformat();yield event
    return deliver(events(),client,limit)

def gcp_collect(sdk,project,log_name,instance,source,fmt,start,end,client,limit=50000):
    window(start,end,limit)
    if not re.fullmatch(r'[a-z][a-z0-9-]{4,62}',project) or not re.fullmatch(r'[A-Za-z0-9_.%/-]+',log_name) or not re.fullmatch(r'[A-Za-z0-9_.:-]+',instance) or fmt not in FORMATS or not source:raise ValueError('Invalid GCP source')
    full=f'projects/{project}/logs/{log_name}'
    filt=f'logName="{full}" AND resource.type="cloudsql_database" AND resource.labels.database_id="{instance}" AND timestamp >= "{start.isoformat()}" AND timestamp < "{end.isoformat()}"'
    def events():
        for entry in sdk.list_entries(resource_names=[f'projects/{project}'],filter_=filt,page_size=1000):
            if not entry.insert_id or not entry.timestamp or entry.log_name!=full or not start<=entry.timestamp<end or entry.resource.type!='cloudsql_database' or entry.resource.labels.get('database_id')!=instance:raise ValueError('Unexpected log identity or scope')
            raw=entry.payload
            if not isinstance(raw,dict):raise ValueError('Only configured structured audit logs supported')
            # Provider payload may contain SQL; existing adapter strips it. Normalized payload must be metadata only.
            yield parse(json.dumps(raw),fmt,uid('gcp',source,full,instance,entry.timestamp.isoformat(),entry.insert_id))
    return deliver(events(),client,limit)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('provider',choices=['azure','gcp']);p.add_argument('--source',required=True);p.add_argument('--checkpoint',required=True);p.add_argument('--start',required=True);p.add_argument('--window',type=int,default=60);p.add_argument('--overlap',type=int,default=120);p.add_argument('--lag',type=int,default=180);p.add_argument('--workspace');p.add_argument('--resource');p.add_argument('--project');p.add_argument('--log-name');p.add_argument('--instance');p.add_argument('--format',choices=FORMATS,default='pg-json');p.add_argument('--once',action='store_true');a=p.parse_args()
    start=datetime.fromisoformat(a.start.replace('Z','+00:00'))
    if start.tzinfo is None or not 1<=a.window<=3600 or not 0<=a.overlap<=86400 or not 0<=a.lag<=86400:p.error('Invalid timing')
    if a.provider=='azure':
        if not a.workspace or not a.resource:p.error('Workspace and resource required')
        from azure.identity import DefaultAzureCredential
        from azure.monitor.query import LogsQueryClient
        sdk=LogsQueryClient(DefaultAzureCredential());identity=['azure',a.source,a.workspace,a.resource];fn=lambda s,e,c:azure_collect(sdk,a.workspace,a.resource,a.source,s,e,c)
    else:
        if not all([a.project,a.log_name,a.instance]):p.error('Project, log-name and instance required')
        from google.cloud import logging
        sdk=logging.Client(project=a.project);identity=['gcp',a.source,a.project,a.log_name,a.instance,a.format];fn=lambda s,e,c:gcp_collect(sdk,a.project,a.log_name,a.instance,a.source,a.format,s,e,c)
    cp=Path(a.checkpoint);cursor=int(start.timestamp()*1000)
    if cp.exists():
        prior=json.loads(cp.read_text())
        if prior['identity']!=identity:raise ValueError('Checkpoint identity mismatch')
        cursor=int(prior['cursor'])
    client=Client(os.environ['DMO_SERVER'],os.environ['DMO_AGENT_TOKEN'],ca=os.getenv('DMO_AGENT_CA'))
    while True:
        end=min(cursor+a.window*1000,int((time.time()-a.lag)*1000))
        if end>cursor:
            result=fn(datetime.fromtimestamp(max(0,cursor-a.overlap*1000)/1000,timezone.utc),datetime.fromtimestamp(end/1000,timezone.utc),client);checkpoint(cp,identity,end);cursor=end;print(json.dumps(result),flush=True)
        if a.once:return
        if end>=int((time.time()-a.lag-1)*1000):time.sleep(10)
if __name__=='__main__':main()
