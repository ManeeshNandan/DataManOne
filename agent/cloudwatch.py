"""Read authorised RDS audit log groups through CloudWatch Logs. Only supported structured records."""
import argparse,json,os,tempfile,time,uuid
from pathlib import Path
from datetime import datetime,timezone,timedelta
from agent.collector import Client
from agent.parsers import parse

FORMATS=('pg-json','mysql-json','mariadb-json','oracle-json','sqlserver-json','normalized')

def collect(sdk,group,source,fmt,start_ms,end_ms,client,limit=50000):
    if fmt not in FORMATS or not group or not source or start_ms>=end_ms or not 1<=limit<=100000:raise ValueError('Invalid collection window')
    seen=accepted=duplicates=ignored=0;batch=[]
    def send():
        nonlocal accepted,duplicates
        if not batch:return
        r=client.send('events',batch)
        a=r.get('accepted',0);d=r.get('duplicates',0)
        if type(a) is not int or type(d) is not int or min(a,d)<0 or a+d!=len(batch):raise RuntimeError('Incomplete acknowledgement')
        accepted+=a;duplicates+=d;batch.clear()
    for page in sdk.get_paginator('filter_log_events').paginate(logGroupName=group,startTime=start_ms,endTime=end_ms,PaginationConfig={'PageSize':1000}):
        for row in page.get('events',[]):
            seen+=1
            if seen>limit:raise OverflowError('Window exceeded; retry a narrower window')
            event_id=row['eventId'];stream=row['logStreamName'];raw=row['message']
            if not isinstance(raw,str) or len(raw)>1024*1024:raise ValueError('Invalid log record')
            uid=str(uuid.uuid5(uuid.NAMESPACE_URL,json.dumps([source,group,stream,event_id],separators=(',',':'))))
            # Strict parsing: malformed records stop the window; no silent cursor advancement.
            event=parse(raw,fmt,uid)
            if event is None:ignored+=1;continue
            batch.append(event)
            if len(batch)>=200:send()
    send();return {'seen':seen,'accepted':accepted,'duplicates':duplicates,'ignored':ignored}


def checkpoint(path,identity,value):
    path=Path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            json.dump({'identity':identity,'cursor':value},f);f.flush();os.fsync(f.fileno());f.close();os.replace(tmp,path)
        finally:tmp.unlink(missing_ok=True)


def main():
    import boto3
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--group',required=True);p.add_argument('--source',required=True,help='Unique stable account/region/database label');p.add_argument('--format',choices=FORMATS,required=True);p.add_argument('--region',required=True);p.add_argument('--checkpoint',required=True);p.add_argument('--start',required=True);p.add_argument('--window',type=int,default=60);p.add_argument('--overlap',type=int,default=120);p.add_argument('--lag',type=int,default=180);p.add_argument('--once',action='store_true');a=p.parse_args()
    dt=datetime.fromisoformat(a.start.replace('Z','+00:00'))
    if dt.tzinfo is None or not 1<=a.window<=3600 or not 0<=a.overlap<=86400 or not 0<=a.lag<=86400:p.error('Invalid start or timing')
    cursor=int(dt.timestamp()*1000);identity=[a.source,a.region,a.group,a.format];cp=Path(a.checkpoint)
    if cp.exists():
        prior=json.loads(cp.read_text())
        if prior['identity']!=identity:p.error('Checkpoint identity mismatch')
        cursor=int(prior['cursor'])
    sdk=boto3.client('logs',region_name=a.region);client=Client(os.environ['DMO_SERVER'],os.environ['DMO_AGENT_TOKEN'],ca=os.getenv('DMO_AGENT_CA'))
    while True:
        end=min(cursor+a.window*1000,int((time.time()-a.lag)*1000))
        if end>cursor:
            result=collect(sdk,a.group,a.source,a.format,max(0,cursor-a.overlap*1000),end,client);checkpoint(cp,identity,end);cursor=end;print(json.dumps(result),flush=True)
        if a.once:return
        if end>=int((time.time()-a.lag-1)*1000):time.sleep(10)
if __name__=='__main__':main()
