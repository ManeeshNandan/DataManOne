"""Strict normalized event contract. No SQL text or bind values cross this interface."""
import re, ipaddress, uuid, math, hashlib
from datetime import datetime, timezone
FIELDS = {'source_id','occurred_at','database','db_user','app','client_ip','session','operation','object_name','status','rows','duration_ms','fingerprint'}
LIMITS = {'database':128,'db_user':128,'app':128,'session':128,'object_name':255}
OP = re.compile(r'^[A-Z][A-Z0-9_ ]{0,31}$')
def normalize(data):
    if not isinstance(data,dict) or set(data)-FIELDS: raise ValueError('Unexpected event fields')
    result = {'source_id':uuid.UUID(str(data['source_id']))}
    stamp = datetime.fromisoformat(str(data['occurred_at']).replace('Z','+00:00'))
    if stamp.tzinfo is None: raise ValueError('Timestamp requires offset')
    result['occurred_at'] = stamp.astimezone(timezone.utc)
    for field,limit in LIMITS.items():
        val = data.get(field,'')
        if not isinstance(val,str) or len(val)>limit or any(ord(c)<32 or 0xD800<=ord(c)<=0xDFFF or ord(c)==127 for c in val): raise ValueError('Invalid '+field)
        result[field] = val
    op = data.get('operation','UNKNOWN')
    if not isinstance(op,str) or not OP.fullmatch(op): raise ValueError('Invalid operation')
    result['operation'] = op
    status = data.get('status','unknown')
    if status not in ('unknown','success','failed'): raise ValueError('Invalid status')
    result['status'] = status
    ip = data.get('client_ip')
    if ip is not None and not isinstance(ip,str): raise ValueError('Invalid IP')
    if ip and '%' in ip: raise ValueError('Scoped IP address is not a portable database value')
    result['client_ip'] = str(ipaddress.ip_address(ip)) if ip else None
    rows = data.get('rows')
    if rows is not None and (type(rows) is not int or not 0<=rows<2**63): raise ValueError('Invalid rows')
    result['rows'] = rows
    duration = data.get('duration_ms')
    if duration is not None and (type(duration) not in (int,float) or not math.isfinite(duration) or duration<0): raise ValueError('Invalid duration')
    result['duration_ms'] = duration
    # Coarse fingerprint, deliberately not based on raw SQL or query parameters.
    result['fingerprint'] = hashlib.sha256((op+'\0'+result['object_name']).encode()).hexdigest()
    return result
