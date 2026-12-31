import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from concurrent.futures import ThreadPoolExecutor
from koios_sentinel.alerts import Alerts, notification_text
from koios_sentinel.integrity import Integrity, file_record, snapshot
from koios_sentinel.store import Store, redacted


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scope = self.root / 'scope'
        self.scope.mkdir()
        self.file = self.scope / 'private-configuration'
        self.file.write_text('fixture settings')
        self.store = Store(self.root / 'state')
        self.integrity = Integrity(self.store)

    def baseline(self, paths=None):
        baseline = self.integrity.capture(paths or [self.scope])
        return self.integrity.accept(baseline['id'], baseline['fingerprint'])

    def test_baseline_requires_exact_fresh_approval(self):
        baseline = self.integrity.capture([self.scope])
        with self.assertRaisesRegex(ValueError, 'explicitly'):
            self.integrity.check(baseline['id'])
        with self.assertRaisesRegex(ValueError, 'changed or expired'):
            self.integrity.accept(baseline['id'], 'different')
        self.file.write_text('changed after preview')
        with self.assertRaisesRegex(ValueError, 'Files changed'):
            self.integrity.accept(baseline['id'], baseline['fingerprint'])

    def test_unchanged_modified_added_deleted_and_metadata(self):
        baseline = self.baseline()
        self.assertEqual(self.integrity.check(baseline['id'])['findings'], [])
        self.file.write_text('changed setting')
        self.file.chmod(0o600)
        added = self.scope / 'new-file'
        added.write_text('new')
        report = self.integrity.check(baseline['id'])
        self.assertEqual(report['status'], 'completed')
        self.assertEqual(report['change_counts']['modified'], 1)
        self.assertEqual(report['change_counts']['added'], 1)
        modification = next(item for item in report['findings'] if item['kind'] == 'modified')
        self.assertIn('sha256', modification['changed_attributes'])
        self.file.unlink()
        report = self.integrity.check(baseline['id'])
        self.assertEqual(report['change_counts']['deleted'], 1)
        self.assertEqual(self.integrity.get(baseline['id'])['snapshot'], baseline['snapshot'])

    def test_missing_direct_file_is_missing_evidence_and_finding(self):
        baseline = self.baseline([self.file])
        self.file.unlink()
        report = self.integrity.check(baseline['id'])
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['change_counts']['missing'], 1)
        self.assertEqual(report['coverage']['checked'], 0)

    def test_unreadable_directory_does_not_claim_all_files_deleted(self):
        baseline = self.baseline()
        with patch('koios_sentinel.integrity.os.scandir', side_effect=PermissionError('fixture denied')):
            report = self.integrity.check(baseline['id'])
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['change_counts']['deleted'], 0)
        self.assertTrue(report['skipped'])

    def test_symlinks_and_limits_block_incomplete_baseline_acceptance(self):
        (self.scope / 'link').symlink_to(self.file)
        baseline = self.integrity.capture([self.scope], max_bytes=3)
        self.assertEqual(len(baseline['snapshot']['skipped']), 2)
        with self.assertRaisesRegex(ValueError, 'empty or incomplete'):
            self.integrity.accept(baseline['id'], baseline['fingerprint'])
        with self.assertRaises(OSError):
            file_record(self.scope / 'link', 100)

    def test_private_details_stay_out_of_export_and_report_is_queued(self):
        baseline = self.baseline()
        self.file.write_text('changed')
        report = self.integrity.check(baseline['id'])
        exported = json.dumps(redacted(report))
        self.assertNotIn('private-configuration', exported)
        self.assertNotIn('sha256', exported)
        self.assertNotIn(str(self.root), exported)
        self.assertEqual(redacted(report)['change_counts']['modified'], 1)
        self.assertEqual(self.store.get(report['id']), report)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM reviews WHERE report_id = ?', (report['id'],)).fetchone()[0], 'pending')

    def test_watcher_deduplicates_changes_but_manual_checks_remain_auditable(self):
        baseline = self.baseline()
        self.assertIsNotNone(self.integrity.check(baseline['id'], changes_only=True))
        self.assertIsNone(self.integrity.check(baseline['id'], changes_only=True))
        self.file.write_text('a new state')
        self.assertIsNotNone(self.integrity.check(baseline['id'], changes_only=True))
        self.assertIsNone(self.integrity.check(baseline['id'], changes_only=True))
        self.assertIsNotNone(self.integrity.check(baseline['id']))
        self.assertEqual(len(self.store.reports()), 3)

    def test_concurrent_drift_reports_queue_one_private_alert(self):
        identifier = self.baseline()['id']
        alerts = Alerts(self.store)
        self.integrity.check(identifier)
        self.assertEqual(alerts.items(), [])
        self.file.write_text('private contents')
        with ThreadPoolExecutor(2) as workers:
            reports = list(workers.map(self.integrity.check, [identifier, identifier]))
        self.assertEqual(sum(bool(r.get('integrity_alert')) for r in reports), 1)
        alert, = alerts.items()
        self.assertEqual(alert['kind'], 'integrity_change')
        report = self.store.get(alert['report_id'])
        _, body = notification_text(report, alert['kind'])
        self.assertIn('1 modified', body)
        self.assertNotIn(self.file.name, body)
        self.assertNotIn('private contents', body)
        self.assertNotIn(report['findings'][0]['after']['sha256'], body)
        alerts.choose(alert['id'], 'dismiss')
        self.integrity.check(identifier)
        self.assertEqual(Alerts(self.store).items(), [])
        self.file.unlink()
        self.integrity.check(identifier)
        self.assertEqual(len(alerts.items()), 1)

    def test_failed_queue_insert_rolls_back_observation(self):
        identifier = self.baseline()['id']
        self.file.unlink()
        with patch('koios_sentinel.alerts.enqueue', side_effect=RuntimeError('failed')):
            with self.assertRaises(RuntimeError):
                self.integrity.check(identifier, changes_only=True)
        self.assertEqual(self.store.reports(), [])
        self.assertIsNotNone(self.integrity.check(identifier, changes_only=True))
        self.assertEqual(len(Alerts(self.store).items()), 1)

    def test_watch_pauses_at_stop_and_resumes_without_reading_while_paused(self):
        baseline = self.baseline()
        self.store.set_setting('emergency_stop', True)
        watcher = self.integrity.watch(baseline['id'], interval=1)
        def resume(_):
            self.assertEqual(self.store.reports(), [])
            self.store.set_setting('emergency_stop', False)
        with patch('koios_sentinel.integrity.time.sleep', side_effect=resume):
            result = next(watcher)
        self.assertEqual(result['status'], 'completed')
        watcher.close()

    def test_duplicate_watch_is_rejected(self):
        baseline = self.baseline()
        first = self.integrity.watch(baseline['id'])
        next(first)
        second = self.integrity.watch(baseline['id'])
        with self.assertRaisesRegex(ValueError, 'already owns'):
            next(second)
        first.close()
        second.close()

    def test_baseline_expiry_and_stored_corruption(self):
        baseline = self.integrity.capture([self.scope])
        with self.store.connect() as db:
            db.execute("UPDATE integrity_baselines SET expires_at = '2000-01-01T00:00:00+00:00'")
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.integrity.accept(baseline['id'], baseline['fingerprint'])
        with self.store.connect() as db:
            db.execute("UPDATE integrity_baselines SET body = '{}' ")
        with self.assertRaisesRegex(ValueError, 'integrity check'):
            self.integrity.get(baseline['id'])


    def test_file_events_detect_nested_replacement_and_new_directory(self):
        nested = self.scope / 'nested'
        nested.mkdir()
        config = nested / 'config'
        config.write_text('before')
        baseline = self.baseline()
        watcher = self.integrity.watch(baseline['id'], interval=3)
        self.addCleanup(watcher.close)
        initial = next(watcher)
        if not initial['event_watches']['watched']:
            self.skipTest('inotify unavailable')
        replacement = self.root / 'replacement'
        replacement.write_text('after')
        replacement.replace(config)
        changed = next(watcher)
        self.assertEqual(changed['trigger'], 'filesystem_event')
        self.assertEqual(changed['change_counts']['modified'], 1)
        new = nested / 'new'
        new.mkdir()
        (new / 'file').write_text('added')
        created = next(watcher)
        self.assertEqual(created['trigger'], 'filesystem_event')
        self.assertEqual(created['event_watches']['watched'], 3)
        (new / 'file').unlink()
        self.assertEqual(next(watcher)['trigger'], 'filesystem_event')

    def test_individual_file_and_periodic_fallback(self):
        baseline = self.baseline([self.file])
        watcher = self.integrity.watch(baseline['id'], interval=3)
        self.addCleanup(watcher.close)
        with patch('koios_sentinel.file_events.ctypes.CDLL', side_effect=OSError):
            initial = next(watcher)
            self.assertEqual(initial['event_watches'], {'watched': 0, 'unavailable': 1})
            self.assertIn('Periodic checks', initial['limitations'][0])
            self.file.write_text('periodic change')
            with patch('koios_sentinel.file_events.time.sleep') as sleep:
                self.assertEqual(next(watcher)['trigger'], 'periodic')
                sleep.assert_called_once_with(3)
        self.file.write_text('change after fallback')
        with patch('koios_sentinel.file_events.time.sleep'):
            recovered = next(watcher)
        if recovered['event_watches']['watched']:
            self.file.write_text('event change')
            self.assertEqual(next(watcher)['trigger'], 'filesystem_event')

    def test_state_overlap_cannot_create_feedback_loop(self):
        path = self.store.directory / 'fixture'
        path.write_text('fixture')
        baseline = self.baseline([path])
        with self.assertRaisesRegex(ValueError, 'overlaps'):
            next(self.integrity.watch(baseline['id']))


if __name__ == '__main__':
    unittest.main()
