import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from contextlib import closing
from agent.collector import Client, Spool


class AcknowledgementReliabilityTests(unittest.TestCase):
    def client(self, raw):
        client = Client('http://127.0.0.1', 'synthetic-token', allow_http=True)
        client.opener = Mock()
        client.opener.open.return_value.__enter__ = Mock(return_value=Mock(read=Mock(return_value=raw)))
        client.opener.open.return_value.__exit__ = Mock(return_value=False)
        return client

    def test_duplicate_ack_fields_never_delete_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'queue.sqlite3'
            spool = Spool(path)
            with closing(spool.db) as db:
                with db: db.execute('INSERT INTO queue VALUES (?,?)', ('1', '{}'))
                with self.assertRaises(ValueError):
                    spool.flush(self.client(b'{"accepted":0,"accepted":1,"duplicates":0}'))
            reopened = Spool(path)
            with closing(reopened.db) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM queue').fetchone()[0], 1)
                self.assertEqual(reopened.flush(self.client(b'{"accepted":0,"duplicates":1}')), 1)
                self.assertEqual(db.execute('SELECT count(*) FROM queue').fetchone()[0], 0)

    def test_nonfinite_and_invalid_unicode_ack_rejected(self):
        for raw in (b'{"value":NaN}', b'{"value":1e999}', b'{"value":"\\ud800"}', b'\xff'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.client(raw).send('heartbeat', {})

    def test_oversized_ack_rejected(self):
        with self.assertRaises(ValueError):
            self.client(b' ' * 65537).send('heartbeat', {})

    def test_valid_heartbeat_response(self):
        self.assertEqual(self.client(b'{"ok":true}').send('heartbeat', {}), {'ok': True})
