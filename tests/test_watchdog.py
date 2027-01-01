import tempfile
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess
from pathlib import Path

from koios_sentinel.watchdog import check, sample
from koios_sentinel.store import Store, redacted


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name))
        self.store.set_setting('emergency_stop', True)
        self.store.set_setting('maintenance_mode', True)

    def tick(self, now, cpu=0, invocation='private', state='running'):
        def probe(unit):
            if unit == 'koios-sentinel.service':
                return dict(state=state, cpu=cpu, invocation=invocation)
            return dict(state='idle')
        return check(self.store, probe, lambda: now)['Daily scan']

    def test_stalled_worker_alerts_once_even_during_stop(self):
        for t in range(0, 300, 60):
            self.assertEqual(self.tick(t), 'running')
        self.assertEqual(self.tick(300), 'suspected_stall')
        self.tick(360)
        self.tick(420, state='failed')
        self.assertEqual(len(self.store.reports()), 1)
        report = self.store.reports()[0]
        self.assertEqual(report['findings'][0]['kind'], 'suspected_stall')
        self.assertNotIn('private', str(redacted(report)))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT kind FROM alerts').fetchall(), [('urgent_finding',)])
            self.assertEqual(db.execute('SELECT state FROM reviews').fetchall(), [('pending',)])
        self.tick(480, invocation='new', state='failed')
        self.assertEqual(len(self.store.reports()), 2)

    def test_progress_and_missing_samples_reset_window(self):
        for t in range(0, 300, 60):
            self.tick(t)
        self.tick(300, 100)
        self.tick(360, 100)
        self.tick(800, 100)
        self.assertEqual(self.store.reports(), [])
        def missing(unit):
            raise OSError()
        self.assertEqual(check(self.store, missing)['Daily scan'], 'unavailable')
        self.assertEqual(self.store.reports(), [])

    def test_systemd_retry_wait_is_not_worker_activity(self):
        data = ('LoadState=loaded\nActiveState=activating\nSubState=auto-restart\n'
                'InvocationID=' + 'a'*32 + '\nCPUUsageNSec=29930000')
        with patch('koios_sentinel.watchdog.subprocess.run', return_value=CompletedProcess([], 0, data)) as run:
            self.assertEqual(sample('koios-sentinel.service'), {'state': 'retry_pending'})
            self.assertIn('SubState', run.call_args.args[0][-1])
        for t in range(0, 960, 60):
            self.assertEqual(self.tick(t, state='retry_pending'), 'retry_pending')
        self.assertEqual(self.store.reports(), [])

    def test_one_unavailable_sample_breaks_stall_evidence_without_rearming(self):
        def missing(unit):
            raise OSError()
        for t in range(0, 300, 60):
            self.tick(t)
        check(self.store, missing, lambda: 300)
        for t in range(360, 660, 60):
            self.assertEqual(self.tick(t), 'running')
        self.assertEqual(self.tick(660), 'suspected_stall')
        check(self.store, missing, lambda: 720)
        self.tick(780, state='failed')
        self.assertEqual(len(self.store.reports()), 1)

    def test_unavailable_cpu_is_never_idle_evidence(self):
        data = 'LoadState=loaded\nActiveState=activating\nInvocationID=' + 'a'*32 + '\nCPUUsageNSec=[not set]'
        with patch('koios_sentinel.watchdog.subprocess.run', return_value=CompletedProcess([], 0, data)):
            with self.assertRaises(ValueError):
                sample('koios-sentinel.service')

    def test_integrity_stall_deduplicates_and_rearms_after_progress(self):
        from koios_sentinel.watchdog import watcher_progress, watcher_status
        with patch('koios_sentinel.watchdog.time.time', return_value=100):
            watcher_progress(self.store, 'private-baseline', 60, 'monitoring')
        def sample_at(now):
            return watcher_status(self.store, notify=True, now=now)[0]['state']
        self.assertEqual(sample_at(500), 'paused')
        self.store.set_setting('emergency_stop', False)
        self.assertEqual(sample_at(99), 'unavailable')
        self.assertEqual(sample_at(460), 'monitoring')
        self.assertEqual(sample_at(461), 'suspected_stall')
        self.assertEqual(sample_at(600), 'suspected_stall')
        self.assertEqual(len(self.store.reports()), 1)
        self.assertNotIn('private-baseline', str(redacted(self.store.reports()[0])))
        watcher_progress(self.store, 'private-baseline', 60, 'failed')
        self.assertEqual(sample_at(601), 'failed')
        self.assertEqual(len(self.store.reports()), 2)
        watcher_progress(self.store, 'private-baseline', 60, 'stopped')
        self.assertEqual(sample_at(900), 'stopped')
        self.assertEqual(len(self.store.reports()), 2)
