import base64
import hashlib
import io
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from enterprise.archive import canonical, seal, verify, load_archive, decode_archive
from enterprise.retention import verify_remote_records, require_matching_records
from enterprise.verify_chain import verify_chain


class ArchiveIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.row = {'id': 1, 'asset_id': 'asset', 'source_id': 'source', 'operation': 'SELECT'}
        self.bundle = seal([self.row], self.key, '1')
        self.now = datetime.now(timezone.utc)
        self.until = self.now + timedelta(days=30)
        self.receipt = {'organisation': 1, 'digest': self.bundle['sha256'], 'previous': '', 'version': 'v1', 'retain_until': self.until, 'event_count': 1, 'key': 'audit/1/'+self.bundle['sha256']+'.json'}

    def client(self, raw):
        client = Mock()
        client.get_object_retention.return_value = {'Retention': {'Mode': 'COMPLIANCE', 'RetainUntilDate': self.until}}
        client.head_object.return_value = {'ContentLength': len(raw), 'ChecksumSHA256': base64.b64encode(hashlib.sha256(raw).digest()).decode()}
        client.get_object.return_value = {'Body': io.BytesIO(raw)}
        return client

    def test_strict_archive_reader(self):
        raw = canonical(self.bundle)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'archive.json'
            path.write_bytes(raw)
            self.assertEqual(load_archive(path), self.bundle)
            for bad in (raw.replace(b'"version":1', b'"version":2,"version":1'), b'{"x":NaN}', b'{"x":"\\ud800"}', b'\xff'):
                path.write_bytes(bad)
                with self.assertRaises(ValueError): load_archive(path)
        with patch('enterprise.archive.MAX_ARCHIVE', 8), self.assertRaises(ValueError): decode_archive(raw)

    def test_valid_signature_does_not_override_schema(self):
        for change in ({'version': True}, {'version': 2}, {'records': {}}, {'scope': 1}, {'extra': 1}):
            body = {**self.bundle['body'], **change}
            payload = canonical(body)
            signed = {'body': body, 'sha256': hashlib.sha256(payload).hexdigest(), 'signature': base64.b64encode(self.key.sign(payload)).decode()}
            with self.subTest(change=change), self.assertRaises(ValueError): verify(signed, self.key.public_key())

    def test_record_limit_before_signing(self):
        with patch('enterprise.archive.MAX_RECORDS', 1), self.assertRaises(ValueError): seal(iter([self.row, self.row]), self.key, '1')

    def test_remote_ambiguous_bytes_rejected_even_with_matching_checksum(self):
        raw = canonical(self.bundle).replace(b'"version":1', b'"version":2,"version":1')
        client = self.client(raw)
        with self.assertRaises(ValueError): verify_remote_records(client, 'bucket', self.receipt, self.key.public_key(), self.now)
        self.assertTrue(client.get_object.return_value['Body'].closed)

    def test_exact_signed_record_content(self):
        client = self.client(canonical(self.bundle))
        records = verify_remote_records(client, 'bucket', self.receipt, self.key.public_key(), self.now)
        require_matching_records(records, [self.row])
        for current in ({**self.row, 'id': 2}, {**self.row, 'operation': 'INSERT'}, {**self.row, 'id': True}, {**self.row, 'source_id': 'other'}):
            with self.assertRaises(ValueError): require_matching_records(records, [current])
        client.get_object.assert_called_once_with(Bucket='bucket', Key=self.receipt['key'], VersionId='v1')

    def test_duplicate_identity_across_chain(self):
        second = seal([{**self.row, 'id': 2}], self.key, '1', self.bundle['sha256'])
        with self.assertRaises(ValueError): verify_chain([self.bundle, second], self.key.public_key(), 1, second['sha256'])
        with self.assertRaises(ValueError): verify_chain([], self.key.public_key(), 1, second['sha256'], second['sha256'])
        self.assertEqual(verify_chain([self.bundle], self.key.public_key(), 1, self.bundle['sha256'])['events'], 1)
        offline = seal([{**self.row, 'asset_id': 7}], self.key, '1')
        self.assertEqual(verify_chain([offline], self.key.public_key(), 1, offline['sha256'])['events'], 1)

    def test_invalid_receipt_rejected_before_remote(self):
        for changes in ({'event_count': True}, {'event_count': 0}, {'previous': 'bad'}, {'version': 'null'}, {'organisation': True}):
            client = self.client(canonical(self.bundle))
            with self.assertRaises(ValueError): verify_remote_records(client, 'bucket', {**self.receipt, **changes}, self.key.public_key(), self.now)
            client.get_object_retention.assert_not_called()
