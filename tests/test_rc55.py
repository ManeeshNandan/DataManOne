import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from operations.bounded_transfer import bounded_output
from operations.collect_ci_evidence import collect


class BoundedTransferTests(unittest.TestCase):
    def transfer(self,code,limit=16,timeout=5):
        stream=io.BytesIO()
        self.stream=stream
        with tempfile.TemporaryDirectory() as tmp:
            return bounded_output([sys.executable,'-c',code],stream,limit,
                                  cwd=Path(tmp),timeout=timeout)

    def test_exact_limit_and_binary_integrity(self):
        self.assertEqual(self.transfer("import sys; sys.stdout.buffer.write(bytes(range(16)))"),16)
        self.assertEqual(self.stream.getvalue(),bytes(range(16)))

    def test_oversized_transfer_is_not_written_past_limit(self):
        with self.assertRaises(ValueError):
            self.transfer("import sys; sys.stdout.buffer.write(b'x'*2000000)",limit=16)
        self.assertLessEqual(len(self.stream.getvalue()),16)

    def test_stalled_child_is_terminated(self):
        with self.assertRaises((TimeoutError,subprocess.TimeoutExpired)):
            self.transfer("import time; time.sleep(20)",timeout=.2)

    def test_empty_and_nonzero_exit_are_rejected(self):
        with self.assertRaises(ValueError):
            self.transfer("pass")
        with self.assertRaises(RuntimeError):
            self.transfer("import sys; print('abc'); sys.exit(3)")

    @patch('operations.collect_ci_evidence.release.verify')
    @patch('operations.collect_ci_evidence.checkout_commit',return_value='a'*40)
    @patch('operations.collect_ci_evidence.ci_evidence.workflow_metadata')
    def test_total_budget_before_archive_retrieval(self,metadata,checkout,verify):
        ids={'tests':10,'release':11,'native':12}
        metadata.side_effect=[({'id':i},{},{'a':{'id':i+100,'size_in_bytes':64*1024*1024}})
                              for i in ids.values()]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/'source'
            source.mkdir()
            dest=root/'evidence'
            fetch=Mock()
            with self.assertRaisesRegex(ValueError,'Aggregate'):
                collect(source,dest,'example/project','a'*40,ids,fetch=fetch)
            self.assertEqual(fetch.call_count,9)
            self.assertTrue((dest/'INCOMPLETE').exists())
            self.assertFalse((dest/'assessment.json').exists())
