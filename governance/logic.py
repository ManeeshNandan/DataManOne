"""Pure security/governance routines. Never consume SQL text or row values."""
import base64, hashlib, hmac, json, re, struct, time
from datetime import datetime, timezone


def totp(secret, counter):
    key=base64.b32decode(secret,casefold=True)
    mac=hmac.new(key,struct.pack('>Q',counter),hashlib.sha1).digest()
    offset=mac[-1]&15
    return f'{(int.from_bytes(mac[offset:offset+4],"big")&0x7fffffff)%1000000:06d}'


def verify_totp(secret, code, now=None, last=-1):
    if not isinstance(code,str) or not re.fullmatch(r'[0-9]{6}',code): return None
    current=int(time.time() if now is None else now)//30
    for i in (current,current-1,current+1):
        if i>=0 and i>last and hmac.compare_digest(totp(secret,i),code): return i
    return None


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()


def schema_delta(before,after):
    old={tuple(x[:2]):tuple(x[2:]) for x in before}; new={tuple(x[:2]):tuple(x[2:]) for x in after}
    def keys(items): return [list(k) for k in sorted(items)]
    return {'added':keys(new.keys()-old.keys()),'removed':keys(old.keys()-new.keys()),'changed':keys(k for k in old.keys()&new.keys() if old[k]!=new[k])}


def check_snapshot(payload):
    """Bounded, explicit metadata only. A truncated snapshot cannot establish removals."""
    if not isinstance(payload,dict) or set(payload)!={'database','kind','captured_at','complete','records'}: raise ValueError('Invalid snapshot fields')
    kind=payload['kind']; layouts={'schema':(str,str,str,str),'accounts':(str,bool,bool,bool,bool),'sessions':(str,str,str,str,str,str),'settings':(str,str),'backup':(str,str),'grants':(str,str,str),'dependencies':(str,str,str),'column_dependencies':(str,str,str)}
    if kind not in layouts or type(payload['complete']) is not bool: raise ValueError('Invalid snapshot kind')
    if not isinstance(payload['captured_at'],str):raise ValueError('Invalid timestamp')
    stamp=datetime.fromisoformat(payload['captured_at'].replace('Z','+00:00'))
    if stamp.tzinfo is None: raise ValueError('Timezone required')
    db=payload['database']; rows=payload['records']
    from engine.metadata import text
    text(db,128)
    if not isinstance(rows,list) or len(rows)>5000: raise ValueError('Invalid snapshot')
    for row in rows:
        if not isinstance(row,list) or len(row)!=len(layouts[kind]): raise ValueError('Invalid metadata row')
        for item,t in zip(row,layouts[kind]):
            if type(item) is not t: raise ValueError('Invalid metadata value')
            if t is str: text(item,255)
    if kind=='column_dependencies' and any(not r[0] or not r[1] or r[2] not in ('view_column_reference','foreign_key_column') for r in rows):raise ValueError('Invalid column dependency')
    if kind=='schema' and len({tuple(r[:2]) for r in rows})!=len(rows): raise ValueError('Duplicate column')
    return {**payload,'captured_at':stamp.astimezone(timezone.utc),'records':sorted(rows)}


def posture_checks(kind, rows):
    findings=[]
    if kind=='accounts':
        for name,login,superuser,create_role,replication in rows:
            if login and (superuser or create_role or replication):
                findings.append(('priv:'+fingerprint(name)[:24], 'Privileged login: '+name,'high','Review effective privileges and approval.'))
    if kind=='settings':
        for name,value in rows:
            if name=='ssl' and value!='on': findings.append(('snapshot:ssl','TLS disabled','high','ssl is not on'))
            if name=='password_encryption' and value!='scram-sha-256': findings.append(('snapshot:password','Legacy password hashing configuration','high','password_encryption is not SCRAM'))
            if name=='log_connections' and value=='off': findings.append(('snapshot:connection_log','Connection logging disabled','medium','log_connections is off'))
    if kind=='grants':
        for role,table,permission in rows:
            if role=='PUBLIC' and permission in ('SELECT','UPDATE','DELETE','INSERT','TRUNCATE'):
                findings.append(('grant:'+fingerprint([table,permission])[:24], 'PUBLIC grant on '+table,'high',permission))
    return findings


def correlation(signals):
    """Distinct evidence categories, not an opaque AI probability."""
    known=set(signals)&{'auth','privilege','sensitive','bulk','ddl','honeytoken'}
    score=min(100,sum({'auth':15,'privilege':30,'sensitive':15,'bulk':30,'ddl':35,'honeytoken':70}[s] for s in known))
    return score,sorted(known)
