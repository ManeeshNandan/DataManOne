import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from contextlib import closing
from agent.collector import Spool
from agent.parsers import parse
from engine.batching import encode, fit_prefix, MAX_BODY
from engine.addon_config import is_enabled
from operations.compatibility import run, fixtures, UID, STAMP
from operations.ingestion_benchmark import fixture_benchmark, count_check, stats, worker


class RC9Tests(unittest.TestCase):
    def test_exact_encoded_size(self):
        items=[{'value':'😃'*20},{'value':'ä'*20}]
        self.assertEqual(fit_prefix(items,max_bytes=len(encode(items))),items)
        self.assertEqual(fit_prefix(items,max_bytes=len(encode(items))-1),items[:1])

    def test_limit_count(self):
        self.assertEqual(fit_prefix([1,2,3],max_items=2),[1,2])

    def test_oversize_first(self):
        with self.assertRaises(ValueError):fit_prefix(['large'],max_bytes=3)

    def test_nonfinite(self):
        with self.assertRaises(ValueError):encode([float('nan')])

    def test_batch_retains_unsent(self):
        with tempfile.TemporaryDirectory() as d, closing(Spool(Path(d)/'queue.sqlite3').db) as db:
            # Reuse the real flush method on a large synthetic queued payload.
            spool=Spool.__new__(Spool);spool.db=db
            with db:
                db.executemany('INSERT INTO queue VALUES (?,?)',[(str(i),json.dumps({'value':'😃'*1000})) for i in range(200)])
            client=Mock();client.send.side_effect=lambda k,b:{'accepted':len(b),'duplicates':0}
            n=spool.flush(client);self.assertGreater(n,0);self.assertLess(n,200)
            self.assertLessEqual(len(encode(client.send.call_args.args[1])),MAX_BODY)
            self.assertEqual(db.execute('SELECT count(*) FROM queue').fetchone()[0],200-n)

    def test_failed_ack_retains_batch(self):
        with tempfile.TemporaryDirectory() as d, closing(Spool(Path(d)/'queue.sqlite3').db) as db:
            spool=Spool.__new__(Spool);spool.db=db
            with db:db.execute('INSERT INTO queue VALUES (?,?)',('1','{}'))
            client=Mock();client.send.return_value={'accepted':0,'duplicates':0}
            with self.assertRaises(RuntimeError):spool.flush(client)
            self.assertEqual(db.execute('SELECT count(*) FROM queue').fetchone()[0],1)

    def test_addon_defaults(self):
        for k in ('seasonal_volume','adaptive_volume','online_volume'):
            self.assertFalse(is_enabled({},k));self.assertTrue(is_enabled({k:True},k))
        self.assertTrue(is_enabled({},'plugin:example'));self.assertFalse(is_enabled({'plugin:example':False},'plugin:example'))

    def test_all_export_fixtures(self):
        result=run();self.assertTrue(result['passed'],result);self.assertEqual(len(result['results']),9)

    def test_mysql_boolean_is_not_success_code(self):
        item={'timestamp':STAMP,'class':'general','event':'status','general_data':{'sql_command':'SELECT','status':False}}
        self.assertEqual(parse(json.dumps(item),'mysql-json',UID)['status'],'unknown')

    def test_fixture_pipeline(self):
        result=fixture_benchmark(401)
        self.assertEqual(result['stored_unique'],401);self.assertEqual(result['pending'],0);self.assertEqual(result['batches'],3);self.assertEqual(result['retry_duplicates'],1)

    def test_count_and_percentiles(self):
        for n in (0,100001,True):
            with self.assertRaises(ValueError):count_check(n)
        self.assertEqual(stats([.003,.001,.002]),{'p50_ms':2.0,'p95_ms':3.0,'p99_ms':3.0})

    def test_worker_rejects_default_environment(self):
        from unittest.mock import patch
        with patch.dict('os.environ',{},clear=True), self.assertRaises(RuntimeError):worker(1)
