"""Bounded PostgreSQL extended-query subset: exact catalog, typed text and opt-in binary bind parameters,
text-typed results, Execute all rows, no transaction/session forwarding. Fail closed.
"""
import struct
from copy import deepcopy
from wire.postgres import approve,packet,error
from wire.parameters import parameter_types,decode_value,decode_binary,OIDS

class Reader:
    def __init__(self,data):self.data=data;self.pos=0
    def take(self,n):
        if n<0 or self.pos+n>len(self.data):raise ValueError('Truncated frame')
        x=self.data[self.pos:self.pos+n];self.pos+=n;return x
    def string(self):
        end=self.data.index(b'\0',self.pos);s=self.take(end-self.pos+1)[:-1].decode('utf8')
        if len(s)>8192:raise ValueError('String too large')
        return s
    def u16(self):return struct.unpack('!H',self.take(2))[0]
    def u32(self):return struct.unpack('!I',self.take(4))[0]
    def i32(self):return struct.unpack('!i',self.take(4))[0]
    def done(self):
        if self.pos!=len(self.data):raise ValueError('Unexpected trailing data')

def split_frames(data):
    reader=Reader(data);frames=[]
    while reader.pos<len(data):
        kind=reader.take(1);n=reader.u32();body=reader.take(n-4);frames.append((kind,body))
    return frames

def formats(reader,count,allow_binary):
    n=reader.u16()
    if n not in (0,1,count) or n>1000:raise ValueError('Unexpected format count')
    values=[reader.u16() for _ in range(n)]
    if any(v not in (0,1) or (v==1 and not allow_binary) for v in values):raise ValueError('Unsupported format')
    return tuple(values if n==count else values*count if n==1 else [0]*count)


def describe_columns(columns,result_formats):
    # Every exposed column is PostgreSQL text (OID 25). Its binary representation
    # is the same UTF-8 bytes as its text representation, including masked values.
    return packet(b'T',struct.pack('!H',len(columns))+b''.join(
        c.encode('utf8')+b'\0'+struct.pack('!IhIhih',0,0,25,-1,-1,f)
        for c,f in zip(columns,result_formats)))


class Extended:
    def __init__(self,catalog,principal,executor):
        self.catalog=catalog;self.principal=principal;self.executor=executor;self.statements={};self.portals={};self.failed=False
    def simple(self):
        self.statements.pop('',None);self.portals.clear()
    def step(self,kind,payload):
        """Return bytes and execution outcome (None unless Execute attempted)."""
        if kind==b'S' and not payload:
            self.failed=False;self.portals.clear();return packet(b'Z',b'I'),None
        if self.failed:return b'',None
        r=Reader(payload);outcome=None
        try:
            if kind==b'P':
                name,query=r.string(),r.string()
                if len(name)>128:raise ValueError('Statement name too long')
                n=r.u16()
                if n>16:raise ValueError('Too many parameters')
                declared=[r.u32() for _ in range(n)];r.done()
                entry=approve(self.catalog,self.principal,query,allow_parameters=True)
                types=parameter_types(entry)
                if n>len(types) or any(oid not in (0,OIDS[t]) for oid,t in zip(declared,types)):raise ValueError('Parameter type mismatch')
                if name and (name in self.statements or len(self.statements)>=32):raise ValueError('Statement already exists or limit exceeded')
                self.statements[name]=deepcopy(entry)
                if not name:self.portals.pop('',None)
                return packet(b'1'),None
            if kind==b'B':
                portal,statement=r.string(),r.string()
                if len(portal)>128 or (portal and (portal in self.portals or len(self.portals)>=32)):raise ValueError('Portal unavailable')
                entry=self.statements[statement];types=parameter_types(entry)
                param_formats=formats(r,len(types),entry.get('binary_parameters',False))
                if r.u16()!=len(types):raise ValueError('Parameter count mismatch')
                values=[]
                for t,fmt in zip(types,param_formats):
                    length=r.i32()
                    if length < -1 or length>4096:raise ValueError('Invalid parameter length')
                    values.append((decode_binary if fmt else decode_value)(t,None if length==-1 else r.take(length)))
                result_formats=formats(r,len(entry['columns']),entry.get('binary_text_results',False))
                r.done()
                self.portals[portal]=(entry,False,tuple(values),result_formats);return packet(b'2'),None
            if kind in (b'D',b'C'):
                target,name=r.take(1),r.string();r.done()
                if target not in (b'S',b'P'):raise ValueError('Invalid target')
                mapping=self.statements if target==b'S' else self.portals
                if kind==b'C':mapping.pop(name,None);return packet(b'3'),None
                entry=mapping[name] if target==b'S' else mapping[name][0]
                desc=describe_columns(entry['columns'],[0]*len(entry['columns']) if target==b'S' else mapping[name][3])
                return (packet(b't',struct.pack('!H',len(parameter_types(entry)))+b''.join(struct.pack('!I',OIDS[t]) for t in parameter_types(entry))) if target==b'S' else b'')+desc,None
            if kind==b'E':
                portal=r.string();count=r.u32();r.done();outcome='failed'
                if count!=0:raise ValueError('Partial portal execution unsupported')
                entry,done,values,result_formats=self.portals[portal]
                if done:raise ValueError('Portal already executed')
                # Recheck catalog/role and only return DataRow/CommandComplete, not RowDescription.
                current=approve(self.catalog,self.principal,entry['sql'],allow_parameters=True)
                if current!=entry:raise ValueError('Catalog changed; re-prepare required')
                data=self.executor(current,self.principal,values) if parameter_types(current) else self.executor(current,self.principal)
                frames=split_frames(data)
                if not frames or frames[0][0]!=b'T' or frames[-1][0]!=b'C' or any(k!=b'D' for k,_ in frames[1:-1]):raise ValueError('Unexpected executor output')
                self.portals[portal]=(entry,True,values,result_formats)
                return b''.join(packet(k,v) for k,v in frames[1:]),'success'
            if kind==b'H':r.done();return b'',None
            raise ValueError('Unsupported message')
        except Exception:
            self.failed=True;return error('Extended query denied or unsupported'),outcome
