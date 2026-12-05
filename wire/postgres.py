"""Restricted PostgreSQL v3 simple-query endpoint. TLS client certificates are mandatory.
No passthrough or arbitrary SQL. Restricted typed text and opt-in binary extended protocol supported.
The DBA supplies an exact query catalog and a least-privilege read-only backend identity.
"""
import argparse, hashlib, json, os, socket, socketserver, ssl, struct, threading, logging
from datetime import datetime,timezone
from pathlib import Path
from enterprise.masking import mask_rows, effective_rules

MAX_PACKET=1024*1024
SSL_REQUEST=80877103
PROTOCOL=196608

def read_exact(sock,n):
    if n<0 or n>MAX_PACKET:raise ValueError('Invalid packet length')
    out=bytearray()
    while len(out)<n:
        part=sock.recv(n-len(out))
        if not part:raise EOFError
        out.extend(part)
    return bytes(out)

def packet(kind,payload=b''):
    if len(payload)>MAX_PACKET:raise ValueError('Response too large')
    return kind+struct.pack('!I',len(payload)+4)+payload

def cstr(s):
    if '\0' in s:raise ValueError('NUL in protocol field')
    return s.encode('utf-8')+b'\0'

def error(message,fatal=False):
    return packet(b'E',b'S'+cstr('FATAL' if fatal else 'ERROR')+b'C'+cstr('42501')+b'M'+cstr(message)+b'\0')

def startup(raw):
    if len(raw)<5 or struct.unpack('!I',raw[:4])[0]!=PROTOCOL or not raw.endswith(b'\0\0'):raise ValueError('Unsupported startup')
    fields=raw[4:-2].decode('utf-8').split('\0')
    if len(fields)%2 or len(set(fields[::2]))!=len(fields)//2:raise ValueError('Invalid startup')
    result=dict(zip(fields[::2],fields[1::2]))
    if not result.get('user') or result.get('replication','false')!='false' or result.get('options'):raise ValueError('Unsupported startup options')
    if result.get('client_encoding','UTF8').upper() not in ('UTF8','UTF-8'):raise ValueError('UTF8 required')
    return result

def approve(catalog,principal,query,*,allow_parameters=False):
    if not isinstance(query,str) or len(query)>8192:raise PermissionError('Query denied')
    entries=[e for e in catalog['queries'].values() if e['sql'].strip()==query.strip() and principal['role'] in e['roles'] and principal['organisation_id']==e['organisation_id']]
    if len(entries)!=1:raise PermissionError('Query denied')
    entry=entries[0]
    from wire.parameters import parameter_types
    from wire.catalog import validate_entry
    try: validate_entry(entry)
    except (ValueError,TypeError): raise PermissionError('Invalid approved query') from None
    types=parameter_types(entry)
    if (types and not allow_parameters) or not isinstance(entry.get('columns'),list) or not entry['columns'] or not 1<=entry.get('max_rows',100)<=1000:raise PermissionError('Invalid approved query')
    if not entry['dsn_env'].startswith('DMO_WIRE_DSN_'):raise PermissionError('Invalid backend')
    return entry

def result_packets(columns,rows):
    # All result values are represented as text, including transformed values.
    if len(columns)>1000 or len(rows)>1000:raise ValueError('Result too large')
    output=bytearray(packet(b'T',struct.pack('!H',len(columns))+b''.join(cstr(c)+struct.pack('!IhIhih',0,0,25,-1,-1,0) for c in columns)))
    for row in rows:
        if len(row)!=len(columns):raise ValueError('Result shape mismatch')
        fields=[]
        size=2
        for v in row:
            if v is None:
                size+=4
                if len(output)+size+5>MAX_PACKET:raise ValueError('Result too large')
                fields.append(struct.pack('!i',-1));continue
            if isinstance(v,(bytes,bytearray,memoryview)):raise ValueError('Binary data not supported')
            text=str(v)
            if len(text)>MAX_PACKET:raise ValueError('Value too large')
            value=text.encode('utf-8')
            size+=4+len(value)
            if len(output)+size+5>MAX_PACKET:raise ValueError('Result too large')
            fields.append(struct.pack('!i',len(value))+value)
        output.extend(packet(b'D',struct.pack('!H',len(row))+b''.join(fields)))
        if len(output)>MAX_PACKET:raise ValueError('Result too large')
    output.extend(packet(b'C',cstr('SELECT '+str(len(rows)))))
    if len(output)>MAX_PACKET:raise ValueError('Result too large')
    return bytes(output)

def execute(entry,principal,values=None):
    import psycopg
    from wire.parameters import parameter_types
    types=parameter_types(entry)
    if types and (values is None or len(values)!=len(types)):raise ValueError('Missing bound parameters')
    if not types and values:raise ValueError('Unexpected parameters')
    with psycopg.connect(os.environ[entry['dsn_env']],sslmode='verify-full',connect_timeout=5) as conn:
        conn.read_only=True
        with (psycopg.RawCursor(conn) if types else conn.cursor()) as cur:
            cur.execute("SET LOCAL statement_timeout='5s'")
            cur.execute("SET LOCAL lock_timeout='2s'")
            if types:cur.execute(entry['sql'],values)
            else:cur.execute(entry['sql'])
            if not cur.description or [c.name for c in cur.description]!=entry['columns']:raise ValueError('Unexpected columns')
            rows=cur.fetchmany(entry.get('max_rows',100)+1)
            if len(rows)>entry.get('max_rows',100):raise ValueError('Approved result exceeds configured cap')
            return result_packets(entry['columns'],mask_rows(entry['columns'],rows,effective_rules(entry['columns'],entry.get('masking',{})),principal['role'],os.getenv('DMO_MASK_KEY','').encode()))

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request;s.settimeout(15)
        try:
            if read_exact(s,8)!=struct.pack('!II',8,SSL_REQUEST):return
            s.sendall(b'S');s=self.server.tls.wrap_socket(s,server_side=True)
            digest=hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
            principal=self.server.catalog['principals'].get(digest)
            raw=startup(read_exact(s,struct.unpack('!I',read_exact(s,4))[0]-4))
            if not principal or raw['user']!=principal['user'] or raw.get('database',raw['user'])!=principal['database']:
                s.sendall(error('Client identity denied',True));return
            s.sendall(packet(b'R',struct.pack('!I',0))+b''.join(packet(b'S',cstr(k)+cstr(v)) for k,v in [('server_version','15.0'),('client_encoding','UTF8'),('server_encoding','UTF8'),('DateStyle','ISO, MDY'),('standard_conforming_strings','on')])+packet(b'Z',b'I'))
            from wire.extended import Extended
            from copy import deepcopy
            principal=deepcopy(principal)
            extended=Extended(self.server.catalog,principal,lambda entry, actor, *values: execute(entry,actor,*values))
            while True:
                kind=read_exact(s,1);payload=read_exact(s,struct.unpack('!I',read_exact(s,4))[0]-4)
                # Recheck against the in-memory catalog before processing each frame.
                if self.server.catalog['principals'].get(digest)!=principal:
                    s.sendall(error('Client identity revoked',True));return
                extended.catalog=self.server.catalog
                if kind==b'X':return
                if kind!=b'Q' or extended.failed:
                    data,status=extended.step(kind,payload)
                    if status is not None:logging.getLogger('wire').info(json.dumps({'occurred_at':datetime.now(timezone.utc).isoformat(),'database':principal['database'],'db_user':principal['user'],'client_ip':self.client_address[0],'operation':'SELECT' if status=='success' else 'UNKNOWN','status':status,'app':'DataManOne wire gateway'}))
                    if data:s.sendall(data)
                    continue
                extended.simple()
                try:
                    if not payload.endswith(b'\0') or b'\0' in payload[:-1]:raise ValueError('Invalid query')
                    entry=approve(self.server.catalog,principal,payload[:-1].decode('utf-8'))
                    data=execute(entry,principal)
                    status='success'
                except Exception:data=error('Query denied or execution failed');status='failed'
                logging.getLogger('wire').info(json.dumps({'occurred_at':datetime.now(timezone.utc).isoformat(),'database':principal['database'],'db_user':principal['user'],'client_ip':self.client_address[0],'operation':'SELECT' if status=='success' else 'UNKNOWN','status':status,'app':'DataManOne wire gateway'}))
                s.sendall(data+packet(b'Z',b'I'))
        except (OSError,EOFError,ValueError,UnicodeError,ssl.SSLError):return
        finally:s.close()

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True;daemon_threads=True
    slots=threading.BoundedSemaphore(32)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,*args):
        try:super().process_request_thread(*args)
        finally:self.slots.release()

def main():
    p=argparse.ArgumentParser();p.add_argument('--catalog',required=True);p.add_argument('--cert',required=True);p.add_argument('--key',required=True);p.add_argument('--ca',required=True);p.add_argument('--host',default='127.0.0.1');p.add_argument('--port',type=int,default=6433);p.add_argument('--crl');a=p.parse_args()
    logging.basicConfig(level=logging.INFO,format="%(message)s")
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_2;tls.verify_mode=ssl.CERT_REQUIRED;tls.load_cert_chain(a.cert,a.key);tls.load_verify_locations(a.ca)
    if a.crl:
        tls.load_verify_locations(a.crl);tls.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    from wire.catalog import load
    catalog=load(a.catalog)
    with Server((a.host,a.port),Handler) as server:
        server.tls=tls;server.catalog=catalog;server.serve_forever()
if __name__=='__main__':main()
