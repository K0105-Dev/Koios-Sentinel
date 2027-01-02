from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from koios_sentinel.recovery import AFTER, BEFORE, Journal, drill, fixture_action, reconcile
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
        self.assertEqual(result["restoration"]["evidence"]["interrupted_step"], "restoring")
        claims = [a['request_id'] for a in result['audit'] if a['event'] == 'drill_claimed']
        self.assertEqual(len(set(claims)), 2)

    def test_parallel_claim_and_wrong_direction(self):
        identifier = self.approved()
        with self.assertRaises(ValueError):
            self.journal.claim_drill(identifier, rollback=True)
        with self.assertRaises(ValueError):
            self.journal.claim_drill(identifier, original='unrelated')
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

    def prepare_restore(self):
        identifier = self.approved()
        self.journal.claim_drill(identifier)
        self.journal.transition(identifier, 'preparing_backup', 'applying', {'backup_verified': True})
        (self.folder / 'fixture').write_bytes(AFTER)
        (self.folder / 'backup').write_bytes(BEFORE)
        reconcile(self.folder, self.journal, identifier)
        request = self.policy.request(fixture_action(rollback=True, original=identifier))
        self.policy.decide(request['id'], request['fingerprint'], True)
        return identifier, request['id']

    def test_wrong_link_rolls_back_decision_consumption(self):
        original, request = self.prepare_restore()
        other, _ = self.prepare_restore()
        with self.assertRaises(ValueError):
            self.journal.claim_drill(request, rollback=True, original=other)
        self.assertEqual(self.journal.inspect(other)['phase'], 'review_required')
        self.assertEqual(self.policy.get(request)['state'], 'approved')
        self.assertEqual(self.journal.inspect(original)['phase'], 'review_required')

    def test_interrupted_before_restore_write_does_not_retry(self):
        original, request = self.prepare_restore()
        self.journal.claim_drill(request, rollback=True, original=original)
        restarted = Journal(Store(self.folder / 'state'))
        result = reconcile(self.folder, restarted, request)
        self.assertEqual(result['phase'], 'review_required')
        self.assertEqual(result['evidence']['actual'], 'replacement')
        self.assertEqual(restarted.inspect(original)['phase'], 'review_required')
        self.assertEqual((self.folder / 'fixture').read_bytes(), AFTER)
        with self.assertRaises(ValueError):
            restarted.claim_drill(request, rollback=True, original=original)

    def test_changed_target_or_backup_blocks_verification(self):
        for target, backup in [(b'unrelated', BEFORE), (BEFORE, b'corrupt')]:
            original, request = self.prepare_restore()
            self.journal.claim_drill(request, rollback=True, original=original)
            (self.folder / 'fixture').write_bytes(target)
            (self.folder / 'backup').write_bytes(backup)
            result = reconcile(self.folder, self.journal, original)
            self.assertEqual(result['phase'], 'review_required')
            self.assertEqual(self.journal.inspect(request)['phase'], 'review_required')
            self.assertEqual((self.folder / 'fixture').read_bytes(), target)
