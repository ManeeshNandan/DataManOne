"""Synthetic audit-format contract checks. No live vendor support certification."""
import json
import uuid
from agent.parsers import parse

STAMP='2026-01-01T00:00:00+00:00'
SYNTHETIC_MARKER='SYNTHETIC_VALUE_MUST_NOT_LEAVE_COLLECTOR'
UID=str(uuid.UUID(int=1))


def fixtures():
    pg={'timestamp':STAMP,'dbname':'lab','user':'reader','message':f'AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.sample,SELECT {SYNTHETIC_MARKER},<none>,7'}
    row=['']*23;row[0]=STAMP;row[1]='reader';row[2]='lab';row[13]=pg['message']
    import csv,io
    out=io.StringIO();csv.writer(out).writerow(row)
    return [
        ('pg-json',json.dumps(pg),'SELECT','unknown'),
        ('pg-csv',out.getvalue(),'SELECT','unknown'),
        ('mysql-json',json.dumps({'timestamp':STAMP,'class':'general','event':'status','general_data':{'sql_command':'SELECT','status':0,'query':SYNTHETIC_MARKER}}),'SELECT','success'),
        ('mariadb-json',json.dumps({'timestamp':STAMP,'operation':'READ','retcode':0,'object':'sample','query':SYNTHETIC_MARKER}),'SELECT','success'),
        ('oracle-json',json.dumps({'EVENT_TIMESTAMP_UTC':STAMP,'ACTION_NAME':'SELECT','RETURN_CODE':0,'SQL_TEXT':SYNTHETIC_MARKER}),'SELECT','success'),
        ('sqlserver-json',json.dumps({'event_time':STAMP,'action_name':'SELECT','succeeded':False,'statement':SYNTHETIC_MARKER}),'SELECT','unknown'),
        ('mongo-json',json.dumps({'ts':STAMP,'atype':'authCheck','param':{'command':'find','ns':'lab.sample','args':SYNTHETIC_MARKER},'result':0}),'SELECT','unknown'),
        ('clickhouse-json',json.dumps({'event_time':STAMP,'type':'QueryFinish','query_kind':'Select','result_rows':7,'query':SYNTHETIC_MARKER}),'SELECT','success'),
        ('normalized',json.dumps({'occurred_at':STAMP,'operation':'SELECT','status':'unknown'}),'SELECT','unknown'),
    ]


def run():
    results=[]
    for fmt,raw,op,status in fixtures():
        try:
            item=parse(raw,fmt,UID)
            if item['source_id']!=UID or item['operation']!=op or item['status']!=status:
                raise ValueError('Unexpected normalized event')
            if SYNTHETIC_MARKER in json.dumps(item) or 'query' in item:
                raise ValueError('Sensitive query data escaped')
            results.append({'format':fmt,'status':'passed','scope':'synthetic fixture only'})
        except (AssertionError,ValueError,TypeError,KeyError,AttributeError) as exc:
            results.append({'format':fmt,'status':'failed','error_type':type(exc).__name__})
    return {'scope':'synthetic export-format compatibility; does not certify any database version or live connection','results':results,'passed':all(row['status']=='passed' for row in results)}


def main():
    result=run(); print(json.dumps(result,indent=2));return 0 if result['passed'] else 1

if __name__=='__main__': raise SystemExit(main())
