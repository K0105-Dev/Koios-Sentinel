from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from koios_sentinel.policy import Action, Policy, classify
from koios_sentinel.store import Store


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / 'state')
        self.policy = Policy(self.store)
        self.action = Action('install_update', 'example-app@2', {'version': '2'}, 'Test update',
                             update_class='nonsecurity', reversible=True)

    def test_strictest_rule(self):
        self.assertEqual(classify(self.action)['level'], 'routine')
        for category in ('security', 'mixed', 'unclassified'):
            action = replace(self.action, update_class=category)
            self.assertEqual(classify(action)['level'], 'restricted')
            self.assertEqual(classify(replace(action, requires_elevation=True))['level'], 'administrative')
        self.assertEqual(classify(replace(self.action, reversible=False))['level'], 'restricted')
        self.assertEqual(classify(Action('firewall_rule', 'peer:123', {}, 'test'))['level'], 'administrative')

    def test_observation_preview_never_executes(self):
        preview = self.policy.preview(self.action)
        self.assertFalse(preview['executable'])
        self.assertIn('Observation mode blocks changes', preview['holds'])
        self.assertIn('No live action executor is installed', preview['holds'])

    def test_changed_request_and_repeated_consent_rejected(self):
        request = self.policy.request(self.action)
        changed = replace(self.action, target='example-app@3')
        with self.assertRaisesRegex(ValueError, 'details changed'):
            self.policy.decide(request['id'], changed.fingerprint(), True)
        decided = self.policy.decide(request['id'], request['fingerprint'], True)
        self.assertEqual(decided['state'], 'approved')
        with self.assertRaisesRegex(ValueError, 'already has a decision'):
            self.policy.decide(request['id'], request['fingerprint'], True)
        new = self.policy.request(self.action)
        self.assertEqual(new['state'], 'pending')
        self.assertNotEqual(new['id'], request['id'])

    def test_maintenance_blocks_approval_even_after_quick_resume(self):
        from unittest.mock import patch
        action = replace(self.action, parameters={'adapter': 'apt_simulation'})
        request = self.policy.request(action)
        def interrupted(target):
            self.policy.control('maintenance_mode', True)
            self.policy.control('maintenance_mode', False)
            return action
        with patch('koios_sentinel.updates.apt_preview', side_effect=interrupted):
            result = self.policy.decide(request['id'], request['fingerprint'], True)
        self.assertEqual(result['state'], 'cancelled')
        self.policy.control('maintenance_mode', True)
        request = self.policy.request(action)
        with patch('koios_sentinel.updates.apt_preview') as simulate:
            result = self.policy.decide(request['id'], request['fingerprint'], True)
            simulate.assert_not_called()
        self.assertEqual(result['state'], 'cancelled')
        request = self.policy.request(action)
        self.assertEqual(self.policy.decide(request['id'], request['fingerprint'], False)['state'], 'denied')

    def test_denied_and_expired_requests(self):
        request = self.policy.request(self.action)
        self.assertEqual(self.policy.decide(request['id'], request['fingerprint'], False)['state'], 'denied')
        request = self.policy.request(self.action)
        with self.store.connect() as db:
            db.execute("UPDATE action_requests SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (request['id'],))
        self.assertEqual(self.policy.decide(request['id'], request['fingerprint'], True)['state'], 'expired')

    def test_open_requests_and_single_expiry_audit(self):
        requests = [self.policy.request(self.action) for _ in range(21)]
        self.assertEqual(self.policy.open_requests(2)['items'][0]['id'], requests[-1]['id'])
        first = requests[0]
        self.policy.decide(first['id'], first['fingerprint'], True)
        with self.store.connect() as db:
            db.execute("UPDATE action_requests SET expires_at='2000-01-01T00:00:00+00:00'")
        self.assertEqual(self.policy.open_requests()['total'], 0)
        self.assertEqual(self.policy.expire_requests(), 20)
        self.assertEqual(self.policy.expire_requests(), 0)
        self.assertEqual(self.policy.get(first['id'])['state'], 'approved')
        self.assertEqual(sum(item['event']=='action_expired' for item in self.policy.history()), 20)

    def test_stop_cancels_requests_and_is_audited(self):
        first = self.policy.request(self.action)
        second = self.policy.request(self.action)
        self.policy.decide(second['id'], second['fingerprint'], True)
        self.policy.control('emergency_stop', True)
        for request in (first, second):
            self.assertEqual(self.policy.get(request['id'])['state'], 'cancelled')
        self.assertTrue(Store(self.store.directory).setting('emergency_stop'))
        self.assertEqual(self.policy.history()[0]['event'], 'emergency_stop')
        self.policy.control('emergency_stop', False)
        self.assertEqual(self.policy.get(first['id'])['state'], 'cancelled')

    def test_rejects_commands_and_loose_booleans(self):
        with self.assertRaises(ValueError):
            Action('shell', 'host', {'command': 'anything'}, 'test')
        with self.assertRaises(ValueError):
            replace(self.action, requires_elevation='false')
        with self.assertRaises(ValueError):
            self.policy.decide('missing', 'x', 'yes')
        with self.assertRaises(ValueError):
            self.policy.request(self.action, ttl_seconds=0)
        with self.assertRaises(ValueError):
            replace(self.action, parameters={'number': float('nan')})


if __name__ == '__main__':
    unittest.main()
