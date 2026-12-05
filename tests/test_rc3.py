import unittest
import subprocess
from types import SimpleNamespace
from unittest.mock import patch
from engine.identifiers import positive_pk, MAX_BIGINT
from engine.strict_json import decode
from operations.validate_release import run, STEPS


class IdentifierTests(unittest.TestCase):
    def test_valid_boundaries(self):
        self.assertEqual(positive_pk('1'),1)
        self.assertEqual(positive_pk(str(MAX_BIGINT)),MAX_BIGINT)

    def test_invalid_identifiers(self):
        for value in ('','0','-1','+1',' 1','1 ','1.1','１','9'*100,str(MAX_BIGINT+1),None,True,1):
            with self.subTest(value=value),self.assertRaises(ValueError):positive_pk(value)

    def test_gateway_input_limits(self):
        self.assertEqual(decode(b'{"id":1}',max_bytes=16384,max_depth=4,max_nodes=256),{'id':1})
        for raw in (b'{"id":1,"id":2}',b'{"id":NaN}',b'{"id":1e500}',b'{"id":"\\ud800"}',b' '*16385):
            with self.subTest(raw=raw[:32]),self.assertRaises(ValueError):decode(raw,max_bytes=16384,max_depth=4,max_nodes=256)


class ValidatorTests(unittest.TestCase):
    def test_dependency_block_is_not_application_failure(self):
        with patch('operations.validate_release.subprocess.run',side_effect=[SimpleNamespace(returncode=0),SimpleNamespace(returncode=1)]) as execute:
            result=run('.')
        self.assertEqual(execute.call_count,2)
        states={g['gate']:g['status'] for g in result['gates']}
        self.assertEqual(states['standalone'],'passed');self.assertEqual(states['django_dependency'],'blocked')
        self.assertEqual(states['django_check'],'not_run');self.assertFalse(result['development_gates_passed'])

    def test_check_failure_stops_migrations(self):
        with patch('operations.validate_release.subprocess.run',side_effect=[SimpleNamespace(returncode=x) for x in (0,0,1)]):result=run('.')
        states={g['gate']:g['status'] for g in result['gates']}
        self.assertEqual(states['django_check'],'failed');self.assertEqual(states['migrate'],'not_run')

    def test_timeout_recorded(self):
        with patch('operations.validate_release.subprocess.run',side_effect=[SimpleNamespace(returncode=0),subprocess.TimeoutExpired('python',1)]):result=run('.')
        self.assertEqual(result['gates'][1]['status'],'timeout')

    def test_interpreter_unavailable(self):
        with patch('operations.validate_release.subprocess.run',side_effect=OSError):result=run('.')
        self.assertEqual(result['gates'][0]['status'],'blocked');self.assertFalse(result['development_gates_passed'])

    def test_success_not_production_approval(self):
        with patch('operations.validate_release.subprocess.run',return_value=SimpleNamespace(returncode=0)) as execute:result=run('.')
        self.assertEqual(execute.call_count,len(STEPS));self.assertTrue(result['development_gates_passed']);self.assertFalse(result['production_approved'])
