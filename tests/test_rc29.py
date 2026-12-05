import json
import unittest
from unittest.mock import Mock, patch
from agent.redis_acl import adapt_acl, collect_once, connect_source, SNAPSHOT_LIMIT


def row(**changes):
    return {'entry-id': 0, 'timestamp-created': 1000, 'timestamp-last-updated': 2000,
            'count': 2, 'reason': 'auth', 'username': 'lab', 'object': 'RAW_MARKER',
            'client-info': 'RAW_MARKER', **changes}


class RedisACLTests(unittest.TestCase):
    def test_metadata_only_and_reasons(self):
        for reason in ('auth', 'command', 'key', 'channel'):
            event = adapt_acl(row(reason=reason), 'lab')
            self.assertEqual(event['operation'], 'LOGIN' if reason == 'auth' else 'UNKNOWN')
            self.assertEqual(event['status'], 'failed')
            self.assertNotIn('RAW_MARKER', json.dumps(event))

    def test_bytes_and_integer_identity(self):
        original = row()
        binary = {k.encode(): str(v).encode() for k, v in original.items()}
        self.assertEqual(adapt_acl(original, 'lab'), adapt_acl(binary, 'lab'))
        self.assertNotEqual(adapt_acl(row(count=3), 'lab')['source_id'], adapt_acl(original, 'lab')['source_id'])

    def test_bad_metadata_rejected(self):
        for field, value in [('entry-id', True), ('count', 0), ('count', '02'), ('timestamp-last-updated', 999),
                             ('timestamp-last-updated', 2**64-1), ('reason', 'other'), ('username', 'a'*129), ('username', b'\xff')]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                adapt_acl(row(**{field: value}), 'lab')
        with self.assertRaises(ValueError): adapt_acl({**row(), b'entry-id': 1}, 'lab')
        with self.assertRaises(ValueError): adapt_acl({}, 'lab')

    def test_url_options_cannot_override_tls(self):
        for url in ('redis://localhost', 'rediss://localhost?ssl_cert_reqs=none', 'rediss://localhost/1', 'rediss://localhost/#x'):
            with self.assertRaises(ValueError): connect_source(url)
        module = Mock()
        with patch.dict('sys.modules', {'redis': module}):
            connect_source('rediss://localhost:6379/0', '/trusted/ca')
        self.assertEqual(module.Redis.from_url.call_args.kwargs['ssl_cert_reqs'], 'required')
        self.assertIs(module.Redis.from_url.call_args.kwargs['ssl_check_hostname'], True)

    def test_snapshot_acknowledgements(self):
        conn, client = Mock(), Mock()
        conn.acl_log.return_value = [row()]
        client.send.side_effect = [{'accepted': 0, 'duplicates': 1}, {'ok': True}]
        self.assertEqual(collect_once(conn, client, 'lab')['duplicates'], 1)
        conn.acl_log.assert_called_once_with(count=SNAPSHOT_LIMIT)
        client.send.side_effect = [{'accepted': 0, 'duplicates': 0}]
        with self.assertRaises(RuntimeError): collect_once(conn, client, 'lab')

    def test_invalid_snapshot_stops_before_send(self):
        for rows in ([row(), row()], [row()] * (SNAPSHOT_LIMIT+1), {}):
            conn, client = Mock(), Mock()
            conn.acl_log.return_value = rows
            with self.assertRaises(ValueError): collect_once(conn, client, 'lab')
            client.send.assert_not_called()

    def test_full_snapshot_is_not_completeness(self):
        conn, client = Mock(), Mock()
        conn.acl_log.return_value = [row(**{'entry-id': i}) for i in range(SNAPSHOT_LIMIT)]
        client.send.side_effect = [{'accepted': SNAPSHOT_LIMIT, 'duplicates': 0}, {'ok': True}]
        self.assertTrue(collect_once(conn, client, 'lab')['snapshot_at_limit'])
