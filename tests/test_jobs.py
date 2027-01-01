import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from koios_sentinel.jobs import Jobs, ac_power, exclusive, mount_exclusions, resource_reason
from koios_sentinel.scanner import scan
from koios_sentinel.store import Store


class JobsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / 'state')
        self.power = 'ac'
        self.load = None
        self.now = '2026-12-30T12:00:00+00:00'
        self.calls = []
        self.outcomes = []
        self.jobs = Jobs(self.store, scanner=self.fake_scan, power=lambda: self.power,
                         resources=lambda: self.load, mounts=lambda: ['/proc', '/sys'], clock=lambda: self.now)
        self.jobs.configure([self.root / 'scope'])

    def fake_scan(self, scopes, **kwargs):
        self.calls.append((scopes, kwargs))
        outcome = self.outcomes.pop(0) if self.outcomes else 'completed'
        return {'schema_version': 1, 'event_type': 'scan', 'id': str(len(self.calls)),
                'scope': scopes, 'started_at': self.now, 'finished_at': self.now,
                'status': outcome, 'severity': 'warning' if outcome == 'failed' else 'info',
                'files_discovered': 0, 'files_scanned': 0,
                'signature': {'version': None, 'age_hours': None, 'stale': None},
                'findings': [], 'skipped': [], 'errors': []}

    def test_weekly_job_remembers_quick_pause_across_retry_boundary(self):
        def fail_after_resume(scopes, **kwargs):
            self.jobs.policy.control('maintenance_mode', True)
            self.jobs.policy.control('maintenance_mode', False)
            return dict(self.fake_scan(scopes, **kwargs), status='failed')
        self.jobs.scanner = fail_after_resume
        self.assertEqual(self.jobs.run(), {'state':'deferred', 'reason':'maintenance_mode'})
        self.assertEqual(len(self.calls), 1)
        self.jobs.scanner = self.fake_scan
        self.assertEqual(self.jobs.run()['state'], 'completed')

    def test_battery_and_missing_sensors_keep_original_due_date(self):
        due = self.jobs.status()['jobs'][0]['next_due']
        for power, reason in [('battery', 'battery'), ('unknown', 'power_evidence_unavailable')]:
            self.power = power
            self.assertEqual(self.jobs.run()['reason'], reason)
            self.assertEqual(self.jobs.status()['jobs'][0]['next_due'], due)
        self.assertEqual(self.calls, [])
        self.power = 'ac'
        self.assertEqual(self.jobs.run()['state'], 'completed')
        self.assertEqual(self.jobs.run()['state'], 'not_due')
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.jobs.status()['jobs'][0]['next_due'], '2027-01-04T00:00:00+00:00')

    def test_missed_weeks_coalesce_after_restart(self):
        self.now = '2027-02-01T12:00:00+00:00'
        restarted = Jobs(self.store, scanner=self.fake_scan, power=lambda: 'ac', resources=lambda: None,
                         mounts=lambda: ['/proc', '/sys'], clock=lambda: self.now)
        self.assertEqual(restarted.run()['state'], 'completed')
        self.assertEqual(restarted.run()['state'], 'not_due')
        self.assertEqual(len(self.calls), 1)

    def test_stop_maintenance_load_and_mount_evidence_defer(self):
        for control in ('emergency_stop', 'maintenance_mode'):
            self.store.set_setting(control, True)
            self.assertEqual(self.jobs.run()['reason'], control)
            self.store.set_setting(control, False)
        self.load = 'high_load'
        self.assertEqual(self.jobs.run()['reason'], 'high_load')
        self.load = None
        self.jobs.mounts = lambda: ['/']
        self.assertEqual(self.jobs.run()['reason'], 'root_filesystem_unsupported')
        self.jobs.mounts = lambda: (_ for _ in ()).throw(ValueError('fixture invalid'))
        self.assertEqual(self.jobs.run()['reason'], 'mount_evidence_unavailable')
        self.assertEqual(self.calls, [])

    def test_shared_scan_lock_prevents_overlap(self):
        with exclusive(self.store.directory / 'scan.lock'):
            self.assertEqual(self.jobs.run()['reason'], 'scan_active')
        with exclusive(self.store.directory / 'jobs.lock'):
            self.assertEqual(self.jobs.run()['reason'], 'worker_active')
            with self.assertRaisesRegex(ValueError, 'active'):
                self.jobs.configure(['/changed'])
        self.assertEqual(self.calls, [])

    def test_retry_once_then_alert_and_next_period(self):
        self.outcomes = ['failed', 'failed']
        result = self.jobs.run()
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(len(self.calls), 2)
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts WHERE kind='scan_failed'").fetchone()[0], 1)
        self.assertEqual(self.jobs.run()['state'], 'not_due')

    def test_cancellation_preserves_pending_work_without_retry_alert(self):
        self.outcomes = ['failed']
        def cancelled(scopes, **kwargs):
            if not self.calls:
                return self.fake_scan(scopes, **kwargs)
            self.power = 'battery'
            self.assertEqual(kwargs['stop_reason'](force=True), 'battery')
            return dict(self.fake_scan(scopes, **kwargs), deferred_reason='battery', status='failed')
        self.jobs.scanner = cancelled
        result = self.jobs.run()
        self.assertEqual(result, {'state': 'deferred', 'reason': 'battery'})
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.store.get('2')['attempt'], 2)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0], 0)
        self.assertEqual(self.jobs.status()['jobs'][0]['next_due'], self.now)
        self.assertEqual(self.jobs.status()['runs'][0]['state'], 'deferred')

    def test_worker_death_is_reconciled_only_after_lock_acquisition(self):
        with self.store.connect() as db:
            db.execute("INSERT INTO job_runs VALUES ('old', 'weekly_scan', ?, NULL, 'running', NULL, '[]')", (self.now,))
        with exclusive(self.store.directory / 'jobs.lock'):
            self.jobs.run()
            self.assertEqual(self.jobs.status()['runs'][0]['state'], 'running')
        self.power = 'battery'
        self.jobs.run()
        self.assertEqual(self.jobs.status()['runs'][0]['state'], 'interrupted')
        self.assertEqual(self.calls, [])

    def test_disable_is_observed_by_active_worker(self):
        def disable_during_scan(scopes, **kwargs):
            self.jobs.disable()
            self.assertEqual(kwargs['stop_reason'](force=True), 'disabled')
            return dict(self.fake_scan(scopes, **kwargs), deferred_reason='disabled', status='failed')
        self.jobs.scanner = disable_during_scan
        self.assertEqual(self.jobs.run()['reason'], 'disabled')
        self.assertEqual(self.jobs.run()['state'], 'disabled')

    def test_mount_change_cancels_active_scan(self):
        def change_mount(scopes, **kwargs):
            self.jobs.mounts = lambda: ['/proc', '/sys', '/new-network-mount']
            self.assertEqual(kwargs['stop_reason'](force=True), 'mount_scope_changed')
            return dict(self.fake_scan(scopes, **kwargs), deferred_reason='mount_scope_changed', status='failed')
        self.jobs.scanner = change_mount
        self.assertEqual(self.jobs.run()['reason'], 'mount_scope_changed')


class EligibilityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_power_evidence_and_peripheral_exclusion(self):
        self.assertEqual(ac_power(self.root), 'unknown')
        supply = self.root / 'adapter'
        supply.mkdir()
        (supply / 'type').write_text('Mains\n')
        (supply / 'online').write_text('0\n')
        self.assertEqual(ac_power(self.root), 'battery')
        (supply / 'online').write_text('1\n')
        self.assertEqual(ac_power(self.root), 'ac')
        (supply / 'scope').write_text('Device\n')
        self.assertEqual(ac_power(self.root), 'unknown')

    def test_mounts_exclude_remote_unknown_and_virtual(self):
        listing = self.root / 'mountinfo'
        listing.write_text('1 0 8:1 / / rw - ext4 /dev/root rw\n'
                           '2 1 0:1 / /proc rw - proc proc rw\n'
                           '3 1 0:2 / /remote\\040share rw - nfs host:/share rw\n'
                           '4 1 0:3 / /unknown rw - fuse.custom custom rw\n')
        excluded = mount_exclusions(listing)
        self.assertIn('/remote share', excluded)
        self.assertIn('/unknown', excluded)
        self.assertNotIn('/', excluded)
        listing.write_text('unrecognized')
        with self.assertRaises(ValueError):
            mount_exclusions(listing)

    def test_private_bind_aliases_use_most_specific_filesystem_root(self):
        listing = self.root / 'mountinfo'
        listing.write_text('1 0 8:1 / / rw - ext4 disk rw\n'
                           '2 1 8:2 /users /home rw - ext4 other rw\n'
                           '3 1 8:2 /users/person /parent rw - ext4 other rw\n'
                           '4 1 8:2 /users/person/state /other\\040name ro - ext4 other ro\n'
                           '5 1 8:2 /users/person/state/reports /nested ro - ext4 other ro\n'
                           '6 1 8:1 /users/person/state /different ro - ext4 disk ro\n'
                           '7 1 8:2 /users/person/state-old /sibling ro - ext4 other ro\n')
        excluded = mount_exclusions(listing, private='/home/person/state')
        self.assertIn('/parent/state', excluded)
        self.assertIn('/other name', excluded)
        self.assertIn('/nested', excluded)
        self.assertNotIn('/different', excluded)
        self.assertNotIn('/sibling', excluded)
        self.assertNotIn('/parent', excluded)

    def test_load_and_memory_evidence(self):
        with patch('koios_sentinel.jobs.os.sched_getaffinity', return_value={0, 1}), patch('koios_sentinel.jobs.os.getloadavg', return_value=(2, 0, 0)):
            self.assertEqual(resource_reason(), 'high_load')
        with patch('koios_sentinel.jobs.os.sched_getaffinity', return_value={0, 1}), patch('koios_sentinel.jobs.os.getloadavg', return_value=(0, 0, 0)), patch.object(Path, 'read_text', return_value='MemTotal: 1000000 kB\nMemAvailable: 100 kB\n'):
            self.assertEqual(resource_reason(), 'memory_pressure')

    def test_real_subprocess_cancel_preserves_urgent_evidence(self):
        target = self.root / 'private-file'
        target.write_text('benign fixture')
        ready = self.root / 'ready'
        executable = self.root / 'scanner'
        executable.write_text('''#!/usr/bin/env python3
import sys,time,os
from pathlib import Path
if '--version' in sys.argv:
    print('ClamAV fixture')
else:
    listing = next(a.split('=',1)[1] for a in sys.argv if a.startswith('--file-list='))
    path = Path(listing).read_text().splitlines()[0]
    print(path + ': Fixture.Signature FOUND', flush=True)
    Path(__file__).with_name('ready').write_text(str(os.getpid()))
    time.sleep(30)
''')
        executable.chmod(0o700)
        result = scan([str(target)], str(executable), stop_reason=lambda: 'battery' if ready.exists() else None)
        self.assertEqual(result['deferred_reason'], 'battery')
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['severity'], 'urgent')
        self.assertEqual(len(result['findings']), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(ready.read_text()), 0)

    def test_cli_emergency_stop_interrupts_active_scan_and_preserves_state(self):
        self.interrupt_cli(False)

    def test_cli_quick_resume_still_interrupts_blocked_version_probe(self):
        self.interrupt_cli(True)

    def interrupt_cli(self, block_version):
        target = self.root / 'fixture'
        target.write_text('benign')
        ready = self.root / 'cli-ready'
        executable = self.root / 'clamscan-fixture'
        executable.write_text("""#!/usr/bin/env python3
import sys,time,os
from pathlib import Path
if '--version' in sys.argv and not Path(__file__).with_name('block-version').exists():
    print('ClamAV fixture')
else:
    Path(__file__).with_name('cli-ready').write_text(str(os.getpid()))
    time.sleep(30)
""")
        executable.chmod(0o700)
        if block_version:
            (self.root / 'block-version').touch()
        state = self.root / 'cli-state'
        command = [sys.executable, '-m', 'koios_sentinel', '--state-dir', str(state)]
        process = subprocess.Popen(command + ['scan', str(target), '--scanner', str(executable), '--retry'],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready.exists(), 'scanner did not start')
            subprocess.run(command + ['stop'], check=True, capture_output=True, text=True)
            if block_version:
                subprocess.run(command + ['resume'], check=True, capture_output=True, text=True)
            output, errors = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2, errors)
            report = json.loads(output)
            self.assertEqual(report['deferred_reason'], 'emergency_stop')
            self.assertEqual(report['files_scanned'], 0)
            self.assertEqual(Store(state).setting('emergency_stop'), not block_version)
            if block_version:
                self.assertIsNone(report['signature']['version'])
            self.assertEqual(len(Store(state).reports()), 1)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(ready.read_text()), 0)
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate()

    def test_power_loss_while_writing_file_list_prevents_scanner_launch(self):
        files = [str(self.root / f'item-{i}') for i in range(2048)]
        with patch('koios_sentinel.scanner.inventory', return_value=(files, [])), \
             patch('koios_sentinel.scanner.run_scanner', return_value=0) as run:
            checks = iter([None, None, 'battery'])
            result = scan([str(self.root)], stop_reason=lambda: next(checks))
        self.assertEqual(result['deferred_reason'], 'battery')
        self.assertEqual(result['files_scanned'], 0)
        self.assertEqual(result['files_discovered'], len(files))
        self.assertEqual(result['skipped'], [{'path': str(self.root), 'reason': 'scanner did not start'}])
        run.assert_called_once()
        self.assertIn('--version', run.call_args.args[0])

    def test_excluded_roots_and_enumeration_cancellation(self):
        target = self.root / 'private-file'
        target.write_text('benign fixture')
        from koios_sentinel.scanner import inventory
        files, skipped = inventory([self.root], excluded_roots=[self.root])
        self.assertEqual(files, [])
        self.assertEqual(len(skipped), 1)
        result = scan([str(self.root)], '/must-not-run', stop_reason=lambda: 'emergency_stop')
        self.assertEqual(result['deferred_reason'], 'emergency_stop')
        self.assertEqual(result['files_scanned'], 0)
        self.assertNotEqual(result['status'], 'completed')


if __name__ == '__main__':
    unittest.main()
