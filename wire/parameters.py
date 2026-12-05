"""Explicit catalog parameter types. No interpolation of client input into SQL."""
import re
from uuid import UUID
OIDS={'text':25,'int4':23,'int8':20,'bool':16,'uuid':2950}

def parameter_types(entry):
    types=entry.get('parameters',[])
    if not isinstance(types,list) or len(types)>16 or any(not isinstance(t,str) or t not in OIDS for t in types):
        raise ValueError('Invalid catalog parameter types')
    return tuple(types)

def decode_value(kind,raw):
    if raw is None:return None
    if len(raw)>4096 or b'\0' in raw:raise ValueError('Invalid parameter length or encoding')
    value=raw.decode('utf-8','strict')
    if kind=='text':return value
    if kind in ('int4','int8'):
        if not re.fullmatch(r'-?[0-9]{1,19}',value):raise ValueError('Invalid integer')
        n=int(value);bits=32 if kind=='int4' else 64
        if not -(2**(bits-1))<=n<2**(bits-1):raise ValueError('Integer out of range')
        return n
    if kind=='bool':
        if value in ('t','true','1'):return True
        if value in ('f','false','0'):return False
        raise ValueError('Invalid boolean')
    if kind=='uuid':return UUID(value)
    raise ValueError('Unsupported type')


def decode_binary(kind,raw):
    """Network byte order PostgreSQL binary representation of supported scalar types."""
    import struct
    if raw is None:return None
    if len(raw)>4096:raise ValueError('Binary parameter too large')
    if kind=='text':return decode_value(kind,raw)
    if kind in ('int4','int8'):
        size,fmt=(4,'!i') if kind=='int4' else (8,'!q')
        if len(raw)!=size:raise ValueError('Invalid binary integer')
        return struct.unpack(fmt,raw)[0]
    if kind=='bool':
        if raw not in (b'\x00',b'\x01'):raise ValueError('Invalid binary boolean')
        return raw==b'\x01'
    if kind=='uuid':
        if len(raw)!=16:raise ValueError('Invalid binary UUID')
        return UUID(bytes=raw)
    raise ValueError('Unsupported binary type')
