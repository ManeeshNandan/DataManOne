import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ci.kafka_secure_probe import retired_metadata_denied, writer_permission, rotate_writer, TOPIC
from operations.ci_report_contract import CONNECTORS, fields


class WriterRotationTests(unittest.TestCase):
    def test_retired_metadata_must_explicitly_deny_both_topics(self):
        denied=SimpleNamespace(error=Mock())
        denied.error.code.return_value=29
        permitted=SimpleNamespace(error=None)
        admin=Mock()
        admin.list_topics.side_effect=lambda topic,**kw:SimpleNamespace(topics={topic:denied})
        self.assertTrue(retired_metadata_denied(Path('/synthetic'),19501,lambda _:admin,29))
        admin.list_topics.side_effect=lambda topic,**kw:SimpleNamespace(topics={
            topic: permitted if topic==TOPIC else denied})
        self.assertFalse(retired_metadata_denied(Path('/synthetic'),19501,lambda _:admin,29))
        admin.list_topics.side_effect=lambda *a,**kw:SimpleNamespace(topics={})
        self.assertFalse(retired_metadata_denied(Path('/synthetic'),19501,lambda _:admin,29))

    def test_rotation_cannot_remove_old_permission_before_replacement_write(self):
        admin=Mock()
        binding=Mock()
        admin.create_acls.return_value={binding:Mock()}
        with patch('ci.kafka_secure_probe.handshake'), patch('ci.kafka_secure_probe.writer_permission',return_value=binding), patch('ci.kafka_secure_probe.wait_acl_visibility'), patch('ci.kafka_secure_probe.send',side_effect=RuntimeError('new writer failed')):
            with self.assertRaisesRegex(RuntimeError,'new writer failed'):
                rotate_writer(Path('/synthetic'),admin)
        admin.delete_acls.assert_not_called()

    def test_rotation_evidence_scope(self):
        _,expected=CONNECTORS['kafka-secure-evidence']
        self.assertEqual(expected['ordered_records_verified'],7)
        for name in ('writer_principal_rotation','retired_ingress_write_denied',
                     'retired_principal_denied_on_all_brokers','replacement_write_after_retirement'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{name:False}),expected)
        for name in ('certificate_revocation_qualified','ca_rotation_qualified'):
            with self.assertRaises(ValueError):
                fields(dict(expected,**{name:True}),expected)
