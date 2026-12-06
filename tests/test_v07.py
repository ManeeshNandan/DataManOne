import json,struct,unittest
from datetime import datetime,timezone
from unittest.mock import patch,MagicMock
from types import SimpleNamespace
from wire.extended import Extended,split_frames
from wire.postgres import approve,cstr,result_packets,execute
from wire.parameters import decode_value
from engine.online import update
from governance.lineage import graph
from governance.logic import check_snapshot

class TypedWireTests(unittest.TestCase):
    def setUp(self):
        self.entry={'sql':'SELECT email FROM safe_view WHERE id=$1::int4 AND region=$2::text','parameters':['int4','text'],'roles':['reader'],'organisation_id':1,'columns':['email'],'dsn_env':'DMO_WIRE_DSN_LAB'}
        self.catalog={'queries':{'demo':self.entry}};self.actor={'role':'reader','organisation_id':1};self.calls=[]
        def run(entry,actor,params):self.calls.append((entry,params));return result_packets(['email'],[['[REDACTED]']])
        self.s=Extended(self.catalog,self.actor,run)
    def step(self,k,v=b''):return self.s.step(k,v)[0]
    def parse(self,oids=(23,25)):return self.step(b'P',b's\0'+cstr(self.entry['sql'])+struct.pack('!H',len(oids))+b''.join(struct.pack('!I',x) for x in oids))
    def bind(self,a=b'42',b=b"x' OR 1=1 --",formats=b'\0\0'):
        return self.step(b'B',b'p\0s\0'+formats+struct.pack('!H',2)+b''.join(struct.pack('!i',len(x))+x if x is not None else struct.pack('!i',-1) for x in (a,b))+b'\0\0')
    def test_typed_roundtrip(self):
        self.assertEqual(self.parse()[:1],b'1');desc=split_frames(self.step(b'D',b'Ss\0'));self.assertEqual(desc[0],(b't',struct.pack('!HII',2,23,25)));self.assertEqual(self.bind()[:1],b'2');result=self.step(b'E',b'p\0'+bytes(4));self.assertIn(b'[REDACTED]',result);self.assertEqual(self.calls[0][1],(42,"x' OR 1=1 --"));self.assertEqual(self.calls[0][0]['sql'],self.entry['sql'])
    def test_parameterless_simple_denied(self):
        with self.assertRaises(PermissionError):approve(self.catalog,self.actor,self.entry['sql'])
        with self.assertRaises(PermissionError):approve(self.catalog,{'role':'reader','organisation_id':2},self.entry['sql'],allow_parameters=True)
    def test_wrong_oid_and_binary(self):
        self.assertEqual(self.parse((25,25))[:1],b'E');self.step(b'S');self.parse();self.assertEqual(self.bind(formats=struct.pack('!HH',1,1))[:1],b'E');self.assertFalse(self.calls)
    def test_range_and_null(self):
        self.parse();self.assertEqual(self.bind(a=b'2147483648')[:1],b'E');self.step(b'S');self.assertEqual(self.bind(b=None)[:1],b'2');self.step(b'E',b'p\0'+bytes(4));self.assertEqual(self.calls[0][1],(42,None))
    def test_catalog_change_denied(self):
        self.parse();self.bind();self.entry['columns']=['private'];self.assertEqual(self.step(b'E',b'p\0'+bytes(4))[:1],b'E');self.assertFalse(self.calls)
    def test_raw_cursor_uses_separate_params(self):
        conn=MagicMock();cursor=MagicMock();cursor.description=[SimpleNamespace(name='email')];cursor.fetchmany.return_value=[('private@example.org',)];conn.__enter__.return_value=conn;cursor.__enter__.return_value=cursor;conn.cursor.return_value=cursor;cursor.fetchone.return_value=(True,True,True,True)
        fake=SimpleNamespace(connect=MagicMock(return_value=conn),RawCursor=MagicMock(return_value=cursor))
        with patch.dict('sys.modules',{'psycopg':fake}),patch.dict('os.environ',{'DMO_WIRE_DSN_LAB':'lab'}):
            result=execute({**self.entry,'masking':{'email':'redact'}},self.actor,(42,'x'))
        cursor.execute.assert_any_call(self.entry['sql'],(42,'x'));self.assertNotIn(b'private@example.org',result)
    def test_value_types(self):
        self.assertTrue(decode_value('bool',b't'));self.assertEqual(str(decode_value('uuid',b'00000000-0000-0000-0000-000000000001')),'00000000-0000-0000-0000-000000000001')
        for kind,value in [('int8',b'9223372036854775808'),('text',b'\xff'),('text',b'x'*4097),('bool',b'maybe')]:
            with self.assertRaises(ValueError):decode_value(kind,value)

class OnlineTests(unittest.TestCase):
    def test_persist_and_alert_without_training(self):
        s={}
        for _ in range(30):s,f=update(s,100)
        s=json.loads(json.dumps(s));new,f=update(s,100000);self.assertTrue(f['anomalous']);self.assertEqual(new,s);new,f=update(s,110);self.assertFalse(f['anomalous']);self.assertEqual(new['samples'],31)
    def test_invalid_state_and_bounds(self):
        for value in (-1,2**63,True):
            with self.assertRaises(ValueError):update({},value)
        with self.assertRaises(ValueError):update({'version':2},1)
    def test_column_dependencies(self):
        data={'database':'lab','kind':'column_dependencies','captured_at':datetime.now(timezone.utc).isoformat(),'complete':True,'records':[['public.child.id','public.parent.id','foreign_key_column'],['public.v','public.parent.id','view_column_reference']]}
        self.assertEqual(len(graph(check_snapshot(data)['records'],'public.parent.id')['nodes']),3)
        with self.assertRaises(ValueError):check_snapshot({**data,'records':[['a','b','invented']]})

class AckTests(unittest.TestCase):
    def test_strict_acknowledgement(self):
        from agent.ack import validate_ack
        self.assertEqual(validate_ack({'accepted':1,'duplicates':2},3),(1,2))
        for bad in ({'accepted':True,'duplicates':2},{'accepted':4,'duplicates':-1},{'accepted':3},{'accepted':3.,'duplicates':0},None):
            with self.assertRaises(RuntimeError):validate_ack(bad,3)
