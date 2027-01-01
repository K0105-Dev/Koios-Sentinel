import json
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.jobs import exclusive
from koios_sentinel.pilot import pilot
from koios_sentinel.pilot_drill import evidence, run, verified
from koios_sentinel.policy import Policy
from koios_sentinel.store import Store


class PilotDrillTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.policy = Policy(self.store)
        self.file = self.enterContext(patch('koios_sentinel.recovery.drill'))
        self.package = self.enterContext(patch('koios_sentinel.package_drill.drill'))
        self.definitions = self.enterContext(patch('koios_sentinel.definition_drill.drill'))

    def test_partial_failure_privacy_and_restart(self):
        self.assertIsNone(evidence(self.store))
        self.file.return_value = dict(restored=True, stop_persisted=True, replay_rejected=True, audit=['secret'])
        self.package.side_effect = ValueError('secret')
        self.definitions.return_value = dict(original_restored=True)
        result = run(self.store)
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(result['checks']['file']['state'], 'passed')
        self.assertEqual(result['checks']['package']['error'], 'ValueError')
        self.assertEqual(result['checks']['definitions']['state'], 'failed')
        self.assertNotIn('secret', json.dumps(self.policy.history()))
        summary = pilot(Store(self.store.directory))
        self.assertEqual(summary['recovery'], result)
        self.assertEqual(summary['observed_days'], 0)
        self.assertEqual(self.policy.open_requests()['total'], 0)

    def test_interrupt_and_lock(self):
        def abort():
            self.assertEqual(evidence(self.store)['state'], 'running')
            raise KeyboardInterrupt
        self.file.side_effect = abort
        with self.assertRaises(KeyboardInterrupt):
            run(self.store)
        result = evidence(self.store)
        self.assertEqual(result['state'], 'interrupted')
        self.assertEqual(result['checks']['file']['state'], 'interrupted')
        self.assertEqual(result['checks']['package']['state'], 'not_run')
        self.file.assert_called_once()
        with exclusive(self.store.directory / 'scan.lock'), self.assertRaises(ValueError):
            run(self.store)

    def test_stop_between_checks_skips_remaining_drills(self):
        def stop():
            self.policy.control('emergency_stop', True)
            return {}
        self.file.side_effect = stop
        self.assertEqual(run(self.store)['state'], 'paused')
        self.package.assert_not_called()
        self.definitions.assert_not_called()
        with self.assertRaises(ValueError):
            run(self.store)

    def test_incomplete_evidence_never_passes(self):
        self.assertFalse(verified('file', dict(restored=True)))
        self.assertFalse(verified('package', dict(restored=True)))
        self.assertFalse(verified('definitions', dict(original_restored=True, fixture_detected=True)))
