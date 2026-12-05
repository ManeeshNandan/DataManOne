import base64,hashlib,json,os,sqlite3,struct,tempfile,time,unittest,threading,socket,ssl
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization,hashes
from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from wire.postgres import approve,startup,result_packets,PROTOCOL,SSL_REQUEST,Server,Handler,packet,read_exact
from governance.provision import resolve
from governance.lineage import graph
from governance.natural import parse
from governance.oidc import claims,pkce,https_url
from agent.multi_inventory import sqlite_rows,payload
from agent.trust import bound,stage
from enterprise.verify_chain import verify_chain
from enterprise.archive import seal

class V04Tests(unittest.TestCase):
    def setUp(self):
        self.principal={'role':'analyst','organisation_id':1,'user':'reader','database':'reporting'}
        self.entry={'sql':'SELECT email FROM safe_view;','roles':['analyst'],'organisation_id':1,'columns':['email'],'dsn_env':'DMO_WIRE_DSN_X','masking':{'email':'redact'}}
        self.catalog={'queries':{'one':self.entry}}
    def test_wire_denies_variations_and_wrong_tenant(self):
        self.assertEqual(approve(self.catalog,self.principal,self.entry['sql']),self.entry)
        for query in ('SELECT * FROM raw;','SELECT email FROM safe_view; DROP TABLE x;','SELECT email FROM safe_view; --x'):
            with self.assertRaises(PermissionError):approve(self.catalog,self.principal,query)
        with self.assertRaises(PermissionError):approve(self.catalog,{**self.principal,'organisation_id':2},self.entry['sql'])
    def test_wire_protocol_encoding(self):
        self.assertEqual(startup(struct.pack('!I',PROTOCOL)+b'user\0reader\0database\0reporting\0\0')['database'],'reporting')
        with self.assertRaises(ValueError):startup(struct.pack('!I',PROTOCOL)+b'user\0reader\0user\0other\0\0')
        result=result_packets(['email'],[['[REDACTED]'],[None]])
        self.assertTrue(result.startswith(b'T'));self.assertIn(b'[REDACTED]',result);self.assertIn(b'SELECT 2\0',result)
        with self.assertRaises(ValueError):result_packets(['x'],[[b'binary']])
    def test_access_catalog(self):
        cfg={'1':{'read':{'role':'dmo_reader','dsn_env':'DMO_LEASE_DSN_X','accounts':['alice']}}}
        self.assertEqual(resolve(cfg,1,'alice','read'),('dmo_reader','DMO_LEASE_DSN_X'))
        for user in ('alice; DROP ROLE x','bob'):
            with self.assertRaises(ValueError):resolve(cfg,1,user,'read')
    def test_lineage(self):
        rows=[['a','b','view'],['b','a','foreign_key'],['c','d','view']]
        self.assertEqual(graph(rows,'a')['nodes'],['a','b']);self.assertEqual(len(graph(rows)['edges']),3)
        with self.assertRaises(ValueError):graph([['a','b','fake']])
    def test_constrained_natural_search(self):
        self.assertEqual(parse('failed logins and last 24 hours'),{'operation':'LOGIN','status':'failed','hours':24})
        self.assertEqual(parse('operation select and database reporting and last 7 days')['hours'],168)
        for q in ('DROP TABLE x;','last 100 days','user a and user b'):
            with self.assertRaises(ValueError):parse(q)
    def test_oidc_token(self):
        import jwt
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048);now=int(time.time())
        token=jwt.encode({'iss':'https://idp.example','aud':'app','sub':'user1','nonce':'challenge','acr':'mfa','iat':now,'auth_time':now,'exp':now+60},key,algorithm='RS256')
        self.assertEqual(claims(token,key.public_key(),'https://idp.example','app','challenge','mfa'),'user1')
        with self.assertRaises(ValueError):claims(token,key.public_key(),'https://idp.example','app','wrong','mfa')
        with self.assertRaises(ValueError):claims(token,key.public_key(),'https://idp.example','app','challenge','weak')
        self.assertEqual(pkce('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
        with self.assertRaises(ValueError):https_url('http://idp.example')
    def test_sqlite_metadata_not_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'lab.sqlite';conn=sqlite3.connect(path);conn.execute('CREATE TABLE customer(id INTEGER,email TEXT)');conn.execute("INSERT INTO customer VALUES(1,'private@example.org')");conn.commit();conn.close()
            result=payload('lab',sqlite_rows(path));self.assertIn(['main.customer','email','TEXT','YES'],result['records']);self.assertNotIn('private@example.org',json.dumps(result))
    def test_signed_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);key=Ed25519PrivateKey.generate();(p/'key').write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));(p/'package').write_bytes(b'example')
            manifest={'version':'0.4.0','sha256':hashlib.sha256(b'example').hexdigest(),'size':7,'filename':'datamanone-agent-0.4.0.zip'};raw=json.dumps(manifest).encode();(p/'manifest').write_bytes(raw);(p/'sig').write_bytes(base64.b64encode(key.sign(raw)))
            args=[p/'package',p/'manifest',p/'sig',p/'key']
            self.assertEqual(stage(*args,'0.3.0',p/'staged').read_bytes(),b'example')
            with self.assertRaises(ValueError):stage(*args,'0.4.0',p/'downgrade')
            (p/'package').write_bytes(b'changed')
            with self.assertRaises(ValueError):stage(*args,'0.3.0',p/'bad')
    def test_archive_chain_complete(self):
        key=Ed25519PrivateKey.generate();first=seal([{'id':1}],key,'1');second=seal([{'id':2}],key,'1',first['sha256'])
        self.assertEqual(verify_chain([first,second],key.public_key(),1,second['sha256'])['events'],2)
        with self.assertRaises(ValueError):verify_chain([first],key.public_key(),1,second['sha256'])
    def test_wire_mtls_socket(self):
        from urllib.parse import quote
        now=datetime.now(timezone.utc);ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Test CA')]);ca=x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),False).sign(ca_key,hashes.SHA256())
        def issue(name,usage):
            k=rsa.generate_private_key(public_exponent=65537,key_size=2048);c=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])).issuer_name(ca_name).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),False).add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),False).add_extension(x509.ExtendedKeyUsage([usage]),False).add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),False).sign(ca_key,hashes.SHA256());return k,c
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'ca').write_bytes(ca.public_bytes(serialization.Encoding.PEM));client_cert=None
            for name,usage in [('localhost',ExtendedKeyUsageOID.SERVER_AUTH),('client',ExtendedKeyUsageOID.CLIENT_AUTH)]:
                k,c=issue(name,usage);(p/(name+'.pem')).write_bytes(c.public_bytes(serialization.Encoding.PEM));(p/(name+'.key')).write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                if name=='client':client_cert=c
            fp=client_cert.fingerprint(hashes.SHA256()).hex();self.assertTrue(bound('agent',quote(client_cert.public_bytes(serialization.Encoding.PEM).decode()),{'agent':[fp]}));self.assertFalse(bound('other',quote(client_cert.public_bytes(serialization.Encoding.PEM).decode()),{'agent':[fp]}))
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_verify_locations(str(p/'ca'));ctx.load_cert_chain(p/'localhost.pem',p/'localhost.key')
            with Server(('127.0.0.1',0),Handler) as server:
                server.tls=ctx;server.catalog={**self.catalog,'principals':{fp:self.principal}};thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
                try:
                    cc=ssl.create_default_context(cafile=str(p/'ca'));cc.load_cert_chain(p/'client.pem',p/'client.key')
                    with socket.create_connection(server.server_address,timeout=3) as raw:
                        raw.sendall(struct.pack('!II',8,SSL_REQUEST));self.assertEqual(raw.recv(1),b'S')
                        with cc.wrap_socket(raw,server_hostname='localhost') as secure:
                            start=struct.pack('!I',PROTOCOL)+b'user\0reader\0database\0reporting\0\0';secure.sendall(struct.pack('!I',len(start)+4)+start)
                            def responses():
                                data=[]
                                while True:
                                    kind=read_exact(secure,1);body=read_exact(secure,struct.unpack('!I',read_exact(secure,4))[0]-4);data.append((kind,body))
                                    if kind==b'Z':return data
                            self.assertEqual(responses()[0][0],b'R')
                            with patch('wire.postgres.execute',return_value=result_packets(['email'],[['[REDACTED]']])) as executor:
                                secure.sendall(packet(b'Q',b'SELECT * FROM raw;\0'));self.assertEqual(responses()[0][0],b'E');executor.assert_not_called()
                                secure.sendall(packet(b'Q',self.entry['sql'].encode()+b'\0'));self.assertIn(b'[REDACTED]',b''.join(v for _,v in responses()));executor.assert_called_once()
                                secure.sendall(packet(b'P',b's\0'+self.entry['sql'].encode()+b'\0\0\0')+packet(b'B',b'p\0s\0'+bytes(6))+packet(b'D',b'Pp\0')+packet(b'E',b'p\0'+bytes(4))+packet(b'S'))
                                frames=responses();self.assertEqual([k for k,_ in frames],[b'1',b'2',b'T',b'D',b'C',b'Z']);self.assertIn(b'[REDACTED]',b''.join(v for _,v in frames));self.assertEqual(executor.call_count,2)
                                binary={**self.entry,'sql':'SELECT email FROM safe_view WHERE id=$1::int4','parameters':['int4'],'binary_parameters':True,'binary_text_results':True}
                                server.catalog['queries']['binary']=binary
                                parse=b'binary\0'+binary['sql'].encode()+b'\0'+struct.pack('!HI',1,23)
                                bind=b'binportal\0binary\0'+struct.pack('!HHHiiHH',1,1,1,4,123,1,1)
                                secure.sendall(packet(b'P',parse)+packet(b'B',bind)+packet(b'D',b'Pbinportal\0')+packet(b'E',b'binportal\0'+bytes(4))+packet(b'S'))
                                frames=responses();self.assertEqual([k for k,_ in frames],[b'1',b'2',b'T',b'D',b'C',b'Z']);self.assertEqual(frames[2][1][-2:],b'\0\1');self.assertIn(b'[REDACTED]',frames[3][1]);executor.assert_called_with(binary,self.principal,(123,))
                            secure.sendall(packet(b'X'))
                finally:server.shutdown();thread.join(3)
