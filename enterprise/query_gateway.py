"""Optional narrow read gateway. Clients select named DBA-approved query templates.
Not a transparent PostgreSQL wire proxy. Source privileges remain authoritative.
"""
import json,os,re,math
from pathlib import Path

def configured_queries():
    file=os.getenv('DMO_QUERY_CATALOG')
    if not file:return {}
    from engine.strict_json import decode
    with Path(file).open('rb') as stream: data=decode(stream.read(2*1024*1024+1),max_depth=12,max_nodes=100000)
    if not isinstance(data,dict):raise ValueError('Invalid query catalogue')
    return data

def authorize(catalog,query_id,org_id,role,params):
    entry=catalog.get(query_id)
    if not isinstance(entry,dict) or type(org_id) is not int or org_id<1 or type(entry.get('organisation_id')) is not int or entry['organisation_id']!=org_id:raise PermissionError('Query not allowed')
    roles=entry.get('roles')
    if not isinstance(roles,list) or not 1<=len(roles)<=64 or any(not isinstance(r,str) or not r or len(r)>128 for r in roles) or len(set(roles))!=len(roles) or not isinstance(role,str) or role not in roles:raise PermissionError('Query not allowed')
    names=entry.get('parameters',[])
    if not isinstance(names,list) or len(names)>32 or any(not isinstance(n,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}',n) for n in names) or len(set(names))!=len(names):raise ValueError('Invalid parameter catalog')
    if not isinstance(params,dict) or set(params)!=set(names):raise ValueError('Incorrect parameters')
    if any(not isinstance(v,(str,int,float,bool,type(None))) or isinstance(v,str) and len(v)>500 or type(v) is float and not math.isfinite(v) for v in params.values()):raise ValueError('Invalid parameter value')
    if not isinstance(entry.get('sql'),str) or not isinstance(entry.get('dsn_env'),str) or not re.fullmatch(r'DMO_GATEWAY_DSN_[A-Z0-9_]+',entry['dsn_env']):raise ValueError('Invalid catalogue')
    if not isinstance(entry.get('columns'),list) or not entry['columns'] or not all(isinstance(c,str) for c in entry['columns']):raise ValueError('Output columns must be explicit')
    from .masking import effective_rules
    effective_rules(entry['columns'],entry.get('masking',{}))
    limit=entry.get('max_rows',100)
    if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Invalid result limit')
    return entry

def execute(entry,params,role=None):
    from .pg_boundary import read_connection
    from django.core.serializers.json import DjangoJSONEncoder
    # Only preconfigured SQL, bound values, independently restricted DB login and TLS.
    dsn=os.environ[entry['dsn_env']]
    with read_connection(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(entry['sql'],params)
            if not cur.description or [c.name for c in cur.description]!=entry['columns']:raise ValueError('Unexpected output schema')
            rows=cur.fetchmany(entry.get('max_rows',100)+1)
            limit=entry.get('max_rows',100)
            # Disallow binary and unexpected objects, bound response before returning.
            from .masking import mask_rows, effective_rules
            if role is None and entry.get('masking'):raise ValueError('Masking requires role context')
            output=mask_rows(entry['columns'],rows[:limit],effective_rules(entry['columns'],entry.get('masking',{})),role,os.getenv('DMO_MASK_KEY','').encode())
            result={'columns':entry['columns'],'rows':output,'truncated':len(rows)>limit}
            encoded=json.dumps(result,cls=DjangoJSONEncoder,allow_nan=False)
            if len(encoded.encode())>1024*1024:raise ValueError('Result exceeds output limit')
            return json.loads(encoded)
