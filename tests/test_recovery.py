from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from koios_sentinel.recovery import Journal, drill, fixture_action, reconcile
from koios_sentinel.store import Store


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.journal = Journal(Store(self.folder / 'state'))
        self.policy = self.journal.policy

    def approved(self):
        request = self.policy.request(fixture_action())
        self.policy.decide(request['id'], request['fingerprint'], True)
        return request['id']

    def test_process_interruption_and_restoration(self):
        result = drill()
        self.assertTrue(result['restored'] and result['stop_persisted'] and result['replay_rejected'])
        self.assertEqual(result['interrupted']['evidence']['interrupted_step'], 'applying')
        claims = [a['request_id'] for a in result['audit'] if a['event'] == 'drill_claimed']
        self.assertEqual(len(set(claims)), 2)

    def test_parallel_claim_and_wrong_direction(self):
        identifier = self.approved()
        with self.assertRaises(ValueError):
            self.journal.claim_drill(identifier, rollback=True)
        def attempt(_):
            try:
                self.journal.claim_drill(identifier)
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(2) as workers:
            self.assertEqual(sum(workers.map(attempt, range(2))), 1)
        self.assertEqual(self.policy.get(identifier)['state'], 'consumed')

    def test_unknown_state_never_overwritten(self):
        identifier = self.approved()
        self.journal.claim_drill(identifier)
        target = self.folder / 'fixture'
        target.write_text('unrelated change')
        first = reconcile(self.folder, self.journal, identifier)
        self.assertEqual(first['evidence']['actual'], 'unknown')
        self.assertFalse(first['evidence']['backup_verified'])
        self.assertEqual(first, reconcile(self.folder, self.journal, identifier))
        self.assertEqual(target.read_text(), 'unrelated change')

    def test_stop_between_preparation_and_apply(self):
        identifier = self.approved()
        self.journal.claim_drill(identifier)
        self.policy.control('emergency_stop', True)
        with self.assertRaises(ValueError):
            self.journal.transition(identifier, 'preparing_backup', 'applying', {})
        self.assertEqual(self.journal.inspect(identifier)['phase'], 'preparing_backup')
