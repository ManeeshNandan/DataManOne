import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from operations.fleet import collector_state, filter_state


class FleetStatusTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 6, tzinfo=timezone.utc)

    def test_status_precedence(self):
        self.assertEqual(collector_state(False, False, self.now, self.now), 'suspended')
        self.assertEqual(collector_state(True, False, self.now, self.now), 'asset_disabled')
        self.assertEqual(collector_state(True, True, None, self.now), 'never_seen')

    def test_recent_boundary(self):
        for delta, status in ((0, 'recent'), (-300, 'recent'), (-301, 'stale'), (1, 'stale')):
            with self.subTest(delta=delta):
                self.assertEqual(collector_state(True, True, self.now+timedelta(seconds=delta), self.now), status)

    def test_unknown_filter_fails_closed(self):
        query = Mock()
        with self.assertRaises(ValueError): filter_state(query, 'other', self.now)
        query.filter.assert_not_called()
        self.assertIs(filter_state(query, '', self.now), query)

    def test_disabled_filter_distinguishes_asset(self):
        query = Mock()
        filter_state(query, 'suspended', self.now)
        query.filter.assert_called_once_with(active=False)
        query.reset_mock()
        filter_state(query, 'asset_disabled', self.now)
        query.filter.assert_called_once_with(active=True, asset__active=False)

    def test_recent_filters_active_collectors_and_assets(self):
        query = Mock()
        filter_state(query, 'recent', self.now)
        query.filter.assert_called_once_with(active=True, asset__active=True)
        query.filter.return_value.filter.assert_called_once_with(last_seen__gte=self.now-timedelta(minutes=5), last_seen__lte=self.now)
