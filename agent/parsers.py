"""Native audit adapters. Unrecognised records are ignored, not labelled successful."""
import csv, json, re, ipaddress
from datetime import datetime, timezone
from engine.events import normalize

COMMANDS={'SELECT','INSERT','UPDATE','DELETE','COPY','TRUNCATE','DROP TABLE','ALTER TABLE','CREATE TABLE','CREATE ROLE','ALTER ROLE','DROP ROLE','GRANT','REVOKE','SET','EXECUTE','CALL','LOGIN','LOGOUT','CREATE INDEX','DROP INDEX','ALTER SYSTEM','UNKNOWN'}

def stamp(s):
    if not s: raise ValueError('Missing source timestamp')
    # PostgreSQL jsonlog UTC and offsets; use UTC log_timezone for deterministic parsing.
    s=str(s).replace(' UTC','+00:00').replace('Z','+00:00')
    dt=datetime.fromisoformat(s)
    if dt.tzinfo is None: raise ValueError('Missing source time zone')
    return dt.isoformat()

def ip(s):
    try: return str(ipaddress.ip_address(s))
    except (ValueError,TypeError): return None

def op(command):
    command=str(command or '').strip().upper()
    return command if command in COMMANDS else 'UNKNOWN'

def pg_json(record, uid):
    msg=record.get('message','') or ''
    event={'source_id':uid,'occurred_at':stamp(record.get('timestamp')),'database':str(record.get('dbname') or ''),'db_user':str(record.get('user') or ''),'app':str(record.get('application_name') or ''),'client_ip':ip(record.get('remote_host')),'session':str(record.get('session_id') or record.get('pid') or ''),'operation':'UNKNOWN','status':'unknown'}
    if msg.startswith('AUDIT: '):
        fields=next(csv.reader([msg[7:]]))
        if len(fields)<9: raise ValueError('Incomplete pgAudit record')
        event['operation']=op(fields[4]); event['object_name']=fields[6] or ''
        if len(fields)>9 and fields[9].isdigit(): event['rows']=int(fields[9])
        # pgAudit records do not prove successful execution or commit.
    elif record.get('state_code') in ('28P01','28000') and record.get('error_severity') in ('FATAL','ERROR'):
        event.update(operation='LOGIN',status='failed')
    elif msg.startswith('connection authorized:'):
        event.update(operation='LOGIN',status='success')
    elif msg.startswith('disconnection:'):
        event.update(operation='LOGOUT',status='success')
    else: return None
    return event

def pg_csv(line,uid):
    # csvlog base columns per PostgreSQL docs. Multiline CSV records must be
    # converted to normalized JSONL before use with the line-based collector.
    row=next(csv.reader([line],strict=True))
    if len(row)<23: raise ValueError('Incomplete PostgreSQL CSV record')
    host=row[4]
    if host.startswith('['): host=host.split(']')[0][1:]
    elif host.count(':')==1: host=host.split(':')[0]
    return pg_json({'timestamp':row[0],'user':row[1],'dbname':row[2],'pid':row[3],'remote_host':host,'session_id':row[5],'error_severity':row[11],'state_code':row[12],'message':row[13],'application_name':row[22]},uid)

def mysql_json(record,uid):
    # MySQL Enterprise audit JSON event shape. MariaDB/other formats use the normalized adapter.
    if not isinstance(record,dict) or 'class' not in record: raise ValueError('Expected audit JSON event')
    kind=record.get('class'); event=record.get('event'); account=record.get('account') or {}; login=record.get('login') or {}
    details=record.get('connection_data') if kind=='connection' else record.get('general_data')
    details=details or {}
    if kind=='connection' and event in ('connect','disconnect'):
        operation='LOGIN' if event=='connect' else 'LOGOUT'
    elif kind=='general' and event in ('status','log'):
        operation=op(details.get('sql_command'))
        if operation=='UNKNOWN': return None
    else: return None
    status=details.get('status'); timestamp=record.get('timestamp')
    return {'source_id':uid,'occurred_at':stamp(timestamp),'db_user':str(account.get('user') or login.get('user') or ''),'client_ip':ip(login.get('ip')),'database':str(details.get('db') or ''),'session':str(record.get('connection_id') or ''),'operation':operation,'status':'success' if type(status) is int and status==0 else 'failed' if type(status) is int else 'unknown'}

def parse(line,format,uid):
    if format=='pg-json': event=pg_json(json.loads(line),uid)
    elif format=='pg-csv': event=pg_csv(line,uid)
    elif format=='mariadb-utc-csv':
        from agent.mariadb_audit import parse_record
        event=parse_record(line,uid)
    elif format=='mongo-profile-json':
        from agent.mongo_profile import adapt
        from engine.strict_json import decode
        event=adapt(decode(line.encode('utf-8'), max_bytes=4096),uid)
    elif format=='mysql-general-json':
        from agent.mysql_general import adapt
        from engine.strict_json import decode
        event=adapt(decode(line.encode('utf-8'), max_bytes=4096),uid)
    elif format=='mysql-json': event=mysql_json(json.loads(line),uid)
    elif format=='normalized':
        event=json.loads(line)
        if not isinstance(event,dict): raise ValueError('Expected JSON object')
        event['source_id']=uid
    else:
        from agent.enterprise_parsers import adapt
        from engine.strict_json import decode
        event=adapt(format,decode(line.encode('utf-8'), max_bytes=1024*1024),uid)
    if event is None: return None
    validated=normalize(event)
    validated['source_id']=str(validated['source_id']); validated['occurred_at']=validated['occurred_at'].isoformat()
    return validated
