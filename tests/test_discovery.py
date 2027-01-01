import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from koios_sentinel.discovery import action, configure
from koios_sentinel.incidents import Incidents
from koios_sentinel.policy import Policy
from koios_sentinel.store import Store, redacted


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.inc = Incidents(self.store, lambda: dict(network='link_up', memory_pressure=False))
        self.runner = self.enterContext(patch('koios_sentinel.discovery.command'))
        self.runner.return_value = dict(ok=True, text='desk.local\t192.0.2.5')
        self.policy = Policy(self.store)

    def enable(self):
        with patch('koios_sentinel.discovery.pilot', return_value={'observed_days':7}):
            configure(self.store, 'desk.local')

    def run_state(self):
        with self.store.connect() as db:
            return db.execute('SELECT state, attempts FROM discovery_runs').fetchone()

    def event(self):
        return self.inc.record('File sharing', 'discovery', 'desk.local')

    def test_remote_printing_and_sharing_share_one_lookup_but_queue_does_not(self):
        self.enable()
        with patch('koios_sentinel.incidents.queue_status', return_value='no_configured_queues'):
            self.inc.record('Printing', 'discovery', 'desk.local')
        self.inc.record('File sharing', 'discovery', 'desk.local', exit_status=1)
        self.runner.assert_not_called()
        printing = self.inc.record('Printing', 'discovery', 'desk.local', exit_status=1, allow_refresh=True)
        sharing = self.inc.record('File sharing', 'discovery', 'desk.local', exit_status=1, allow_refresh=True)
        self.assertEqual(printing['incident_id'], sharing['incident_id'])
        self.runner.assert_called_once()
        self.assertEqual(self.run_state(), ('resolved', 1))

    def test_disabled_before_pilot_and_exact_scope(self):
        with self.assertRaises(ValueError):
            configure(self.store, 'desk.local')
        for host in ['a.b.local','-n.local','desk.local;whoami','office.example','*.local']:
            with self.assertRaises(ValueError):
                action(host)
        self.event()
        self.enable()
        self.inc.record('File sharing', 'discovery', 'other.local')
        self.inc.record('File sharing', 'timeout', 'desk.local')
        self.policy.control('maintenance_mode', True)
        self.event()
        self.runner.assert_not_called()
        self.assertIsNone(self.run_state())

    def test_one_retry_and_no_repeat_or_address_retention(self):
        self.enable()
        self.runner.side_effect = [dict(ok=False), self.runner.return_value]
        report = self.event()
        self.event()
        self.inc.recheck(report['id'])
        self.assertEqual(self.runner.call_count, 2)
        self.runner.assert_called_with(['/usr/bin/avahi-resolve-host-name','-4','desk.local'], timeout=5)
        self.assertEqual(self.run_state(), ('resolved', 2))
        self.assertNotIn('192.0.2.5', json.dumps(self.policy.history()))
        self.assertNotIn('desk.local', json.dumps(redacted(report)))

    def test_changed_approval_cancels_retry(self):
        self.enable()
        def revoke(*args, **kwargs):
            configure(self.store, None)
            self.enable()
            return dict(ok=False)
        self.runner.side_effect = revoke
        self.event()
        self.assertEqual(self.run_state(), ('cancelled', 1))
        self.assertEqual(self.runner.call_count, 1)

    def test_quick_stop_cancels_retry(self):
        self.enable()
        def stop(*args, **kwargs):
            self.policy.control('emergency_stop', True)
            self.policy.control('emergency_stop', False)
            return dict(ok=False)
        self.runner.side_effect = stop
        self.event()
        self.assertEqual(self.run_state(), ('cancelled', 1))

    def test_wrong_host_is_unverified(self):
        self.enable()
        self.runner.return_value = dict(ok=True, text='different.local 192.0.2.5')
        self.event()
        self.assertEqual(self.run_state(), ('unverified', 1))

    def test_interrupted_attempt_is_never_replayed(self):
        self.enable()
        self.runner.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.event()
        self.event()
        self.assertEqual(self.run_state(), ('unconfirmed', 1))
        self.runner.assert_called_once()
