import json
import struct
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from uuid import UUID
from wire.parameters import decode_binary
from wire.catalog import validate_catalog, load
from wire.extended import Extended, split_frames
from wire.postgres import cstr, result_packets, approve
from enterprise.masking import effective_rules, mask_rows


class BinaryProtocolTests(unittest.TestCase):
    def setUp(self):
        self.actor={'organisation_id':1,'role':'reader','user':'alice','database':'lab'}
        self.entry={'organisation_id':1,'roles':['reader'],'sql':'SELECT id,email FROM safe_view WHERE id=$1::int4 AND label=$2::text','columns':['id','email'],'parameters':['int4','text'],'dsn_env':'DMO_WIRE_DSN_LAB','binary_parameters':True,'binary_text_results':True,'masking':{'id':'pass'}}
        self.catalog={'principals':{'a'*64:self.actor},'queries':{'demo':self.entry}}
        self.calls=[]
        def execute(entry,actor,values):
            self.calls.append(values)
            return result_packets(entry['columns'],mask_rows(entry['columns'],[(values[0],'private@example.org')],effective_rules(entry['columns'],entry['masking']),actor['role']))
        self.session=Extended(self.catalog,self.actor,execute)
    def step(self,k,p=b''):return self.session.step(k,p)[0]
    def parse(self):return self.step(b'P',b's\0'+cstr(self.entry['sql'])+struct.pack('!HII',2,23,25))
    def bind(self,number=struct.pack('!i',-42),param_formats=(1,0),result_formats=(0,1)):
        body=b'p\0s\0'+struct.pack('!H',len(param_formats))+b''.join(struct.pack('!H',n) for n in param_formats)+struct.pack('!H',2)
        for value in (number,b'hello'):
            body+=struct.pack('!i',-1 if value is None else len(value))+(value or b'')
        return self.step(b'B',body+struct.pack('!H',len(result_formats))+b''.join(struct.pack('!H',n) for n in result_formats))
    def test_mixed_format_masked_result(self):
        self.assertEqual(self.parse()[:1],b'1');self.assertEqual(self.bind()[:1],b'2')
        desc=split_frames(self.step(b'D',b'Pp\0'))[0][1]
        self.assertEqual(struct.unpack('!h',desc[-2:])[0],1)
        statement_desc=split_frames(self.step(b'D',b'Ss\0'))[-1][1]
        self.assertEqual(struct.unpack('!h',statement_desc[-2:])[0],0)
        result=self.step(b'E',b'p\0'+bytes(4))
        self.assertEqual(self.calls,[(-42,'hello')]);self.assertIn(b'[REDACTED]',result);self.assertNotIn(b'private@example.org',result)
    def test_binary_null(self):
        self.parse();self.assertEqual(self.bind(number=None)[:1],b'2');self.step(b'E',b'p\0'+bytes(4));self.assertEqual(self.calls,[(None,'hello')])
    def test_bad_binary_width_rejected_before_execution(self):
        self.parse();self.assertEqual(self.bind(number=b'123')[:1],b'E');self.assertEqual(self.step(b'E',b'p\0'+bytes(4)),b'');self.assertEqual(self.calls,[])
    def test_binary_result_opt_in(self):
        self.entry['binary_text_results']=False;self.parse();self.assertEqual(self.bind()[:1],b'E');self.assertEqual(self.calls,[])
    def test_catalog_scope_recheck(self):
        self.parse();self.bind();self.entry['masking']['email']='pass';self.assertEqual(self.step(b'E',b'p\0'+bytes(4))[:1],b'E');self.assertEqual(self.calls,[])
    def test_binary_scalar_types(self):
        self.assertEqual(decode_binary('int8',struct.pack('!q',-(2**63))),-(2**63));self.assertFalse(decode_binary('bool',b'\0'));self.assertTrue(decode_binary('bool',b'\1'));self.assertEqual(decode_binary('uuid',bytes(16)),UUID(int=0));self.assertEqual(decode_binary('text','தமிழ்'.encode()),'தமிழ்')
        for kind,value in [('int4',b'1'),('int8',b'x'*9),('bool',b'\2'),('uuid',bytes(15)),('text',b'\xff'),('text',b'\0')]:
            with self.subTest(kind=kind),self.assertRaises(ValueError):decode_binary(kind,value)
    def test_catalog_validation(self):
        self.assertEqual(validate_catalog(self.catalog),self.catalog)
        for field,value in [('max_rows',True),('columns',['email','email']),('dsn_env','OTHER_SECRET'),('binary_parameters','yes'),('masking',{'email':{'reader':'invalid'}}),('organisation_id',True)]:
            bad=deepcopy(self.catalog);bad['queries']['demo'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):validate_catalog(bad)
        bad=deepcopy(self.catalog);bad['queries']['duplicate']=deepcopy(self.entry)
        with self.assertRaises(ValueError):validate_catalog(bad)
    def test_catalog_duplicate_json(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'catalog.json';p.write_text(json.dumps(self.catalog));self.assertEqual(load(p),self.catalog)
            p.write_text('{"principals":{},"principals":{},"queries":{}}')
            with self.assertRaises(ValueError):load(p)
    def test_catalog_scope_without_principal(self):
        self.entry['organisation_id']=2
        with self.assertRaises(ValueError):validate_catalog(self.catalog)
        with self.assertRaises(PermissionError):approve(self.catalog,self.actor,self.entry['sql'],allow_parameters=True)


class MaskingTests(unittest.TestCase):
    def test_missing_mask_is_redacted(self):
        self.assertEqual(mask_rows(['a','b','c'],[(1,'private',None)],effective_rules(['a','b','c'],{'a':'pass'}),'reader'),[[1,'[REDACTED]',None]])
    def test_explicit_role_mask_defaults_to_redact(self):
        rules=effective_rules(['email'],{'email':{'admin':'pass'}})
        self.assertEqual(mask_rows(['email'],[['secret']],rules,'viewer'),[['[REDACTED]']]);self.assertEqual(mask_rows(['email'],[['secret']],rules,'admin'),[['secret']])
    def test_invalid_unused_role_rule_rejected(self):
        with self.assertRaises(ValueError):effective_rules(['email'],{'email':{'reader':'pass','other':'typo'}})
    def test_large_row_budget_rejected(self):
        with self.assertRaises(ValueError):result_packets(['a','b'],[['a'*600000,'b'*600000]])

class HttpCatalogTests(unittest.TestCase):
    def test_duplicate_json_rejected(self):
        from enterprise.query_gateway import configured_queries
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'catalog.json';p.write_text('{"q":{},"q":{}}')
            with patch.dict('os.environ',{'DMO_QUERY_CATALOG':str(p)}),self.assertRaises(ValueError):configured_queries()
    def test_invalid_mask_rejected_before_db_execution(self):
        from enterprise.query_gateway import authorize
        entry={'organisation_id':1,'roles':['analyst'],'parameters':['id'],'dsn_env':'DMO_GATEWAY_DSN_LAB','sql':'SELECT email FROM safe_view WHERE id=%(id)s','columns':['email'],'masking':{'email':'typo'}}
        with self.assertRaises(ValueError):authorize({'q':entry},'q',1,'analyst',{'id':1})
    def test_duplicate_parameter_rejected(self):
        from enterprise.query_gateway import authorize
        entry={'organisation_id':1,'roles':['analyst'],'parameters':['id','id'],'dsn_env':'DMO_GATEWAY_DSN_LAB','sql':'SELECT email FROM safe_view WHERE id=%(id)s','columns':['email']}
        with self.assertRaises(ValueError):authorize({'q':entry},'q',1,'analyst',{'id':1})
