"""Adapters for exported native audit records (JSONL), not live DB drivers.
Export timestamps must carry an offset; unknown execution outcomes stay unknown.
"""
from datetime import datetime,timezone

def timestamp(v):
    if isinstance(v,dict): v=v.get('$date')
    if isinstance(v,dict): v=int(v['$numberLong'])
    if isinstance(v,(float,int)): return datetime.fromtimestamp(v/1000,timezone.utc).isoformat()
    d=datetime.fromisoformat(str(v).replace('Z','+00:00'))
    if d.tzinfo is None: raise ValueError('Missing time zone')
    return d.isoformat()

def status(v):
    return 'success' if v is True or type(v) is int and v==0 else 'failed' if v is False or type(v) is int else 'unknown'

def operation(v):
    from agent.parsers import op
    aliases={'LOGON':'LOGIN','LOGOFF':'LOGOUT','CONNECT':'LOGIN','DISCONNECT':'LOGOUT','BATCH COMPLETED':'EXECUTE','RPC COMPLETED':'EXECUTE','FIND':'SELECT','AGGREGATE':'SELECT','REMOVE':'DELETE','READ':'SELECT','WRITE':'UNKNOWN','SELECT TABLE':'SELECT','INSERT TABLE':'INSERT','UPDATE TABLE':'UPDATE','DELETE TABLE':'DELETE'}
    v=str(v or '').strip().upper();return op(aliases.get(v,v))

def adapt(kind,r,uid):
    if not isinstance(r,dict): raise ValueError('Expected object')
    if kind=='oracle-json':
        # Export UNIFIED_AUDIT_TRAIL using documented uppercase column aliases.
        from agent.oracle_audit import audit_timestamp, return_status
        return dict(source_id=uid,occurred_at=audit_timestamp(r['EVENT_TIMESTAMP_UTC']),db_user=r.get('DBUSERNAME') or '',operation=operation(r.get('ACTION_NAME')),object_name='.'.join(x for x in (r.get('OBJECT_SCHEMA'),r.get('OBJECT_NAME')) if x),session=str(r.get('SESSIONID') or ''),status=return_status(r.get('RETURN_CODE')),app=r.get('CLIENT_PROGRAM_NAME') or '')
    if kind=='sqlserver-json':
        # SQL Server Audit export; action_id mapping supplied by export joining sys.dm_audit_actions.
        # SQL Server Audit succeeded is a permission check except for logins.
        oper=operation(r.get('action_name'))
        code=r.get('succeeded'); code=code if oper=='LOGIN' and type(code) is bool else None
        return dict(source_id=uid,occurred_at=timestamp(r['event_time']),db_user=r.get('session_server_principal_name') or r.get('server_principal_name') or '',database=r.get('database_name') or '',operation=oper,object_name='.'.join(x for x in (r.get('schema_name'),r.get('object_name')) if x),client_ip=valid_ip(r.get('client_ip')),session=str(r.get('session_id') or ''),app=r.get('application_name') or '',status=status(code))
    if kind=='mongo-json':
        # MongoDB Enterprise audit JSON. Do not forward param.args or command documents.
        atype=r.get('atype');p=r.get('param') or {};users=r.get('users') or []; remote=r.get('remote') or {}
        if atype=='authenticate': oper='LOGIN'
        elif atype=='authCheck': oper=operation(p.get('command'))
        else: return None
        # authCheck success is authorization, not execution success.
        return dict(source_id=uid,occurred_at=timestamp(r['ts']),db_user=str(users[0].get('user','') if users else p.get('user','')),database=str(users[0].get('db','') if users else p.get('db','')),client_ip=valid_ip(remote.get('ip')),operation=oper,object_name=str(p.get('ns') or ''),status=status(r.get('result')) if atype=='authenticate' else 'unknown')
    if kind=='mariadb-json':
        # JSON export of server_audit CSV fields, query argument deliberately omitted.
        return dict(source_id=uid,occurred_at=timestamp(r['timestamp']),db_user=r.get('username') or '',database=r.get('database') or '',session=str(r.get('connectionid') or ''),operation=operation(r.get('operation')),object_name=(r.get('object') or '') if r.get('operation') in ('READ','WRITE') else '',status=status(r.get('retcode')))
    if kind=='clickhouse-json':
        # system.query_log projection only. QueryStart is not an execution outcome.
        t=r.get('type')
        if t not in ('QueryFinish','ExceptionBeforeStart','ExceptionWhileProcessing','QueryStart'):
            return None
        from agent.clickhouse_audit import result_rows
        return dict(source_id=uid,occurred_at=timestamp(r['event_time']),db_user=r.get('user') or '',database=r.get('current_database') or '',operation=operation(r.get('query_kind')),session=str(r.get('query_id') or ''),client_ip=valid_ip(r.get('address')),rows=result_rows(r.get('result_rows')) if t=='QueryFinish' else None,status='success' if t=='QueryFinish' else 'failed' if t in ('ExceptionBeforeStart','ExceptionWhileProcessing') else 'unknown')
    raise ValueError('Unsupported adapter')

def valid_ip(v):
    import ipaddress
    try:return str(ipaddress.ip_address(v))
    except (ValueError,TypeError):return None

FORMATS=('oracle-json','sqlserver-json','mongo-json','mariadb-json','clickhouse-json')
