import tempfile
import unittest
from pathlib import Path
from operations.locked_profile import compare, read_lock
from ci.security_probe import require_response


class LockedProfileTests(unittest.TestCase):
    def test_normalizes_names_and_excludes_bootstrap_tools(self):
        self.assertTrue(compare({'a-b': '1.0'}, [('A_B', '1.0'), ('pip', '2')])['passed'])

    def test_missing_mismatched_and_extra_packages(self):
        result = compare({'a': '1', 'b': '2'}, [('A', '3'), ('c', '4')])
        self.assertEqual((result['missing'], result['mismatched'], result['unexpected']), (['b'], ['a'], ['c']))
        self.assertFalse(result['passed'])

    def test_invalid_locks_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'lock.txt'
            for content in ('', 'a>=1\n', 'A_B==1\na-b==2\n'):
                path.write_text(content)
                with self.assertRaises(ValueError): read_lock(path)

    def test_duplicate_installed_distribution_rejected(self):
        with self.assertRaises(ValueError): compare({'a': '1'}, [('A', '1'), ('a', '1')])

    def test_headers_fail_closed(self):
        headers = {'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff',
                   'Cache-Control': 'private, no-store', 'Strict-Transport-Security': 'max-age=31536000',
                   'Content-Security-Policy': "frame-ancestors 'none'"}
        require_response(403, headers, 403)
        with self.assertRaises(RuntimeError): require_response(200, headers, 403)
        for key in headers:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                require_response(403, {k: v for k, v in headers.items() if k != key}, 403)
