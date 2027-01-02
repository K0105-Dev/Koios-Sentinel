from datetime import date, datetime
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.pilot import annotate, daily_context, pilot
from koios_sentinel.store import Store, redacted


class PilotTests(unittest.TestCase):
    def test_only_unpaused_daily_lock_conflicts_request_retry(self):
        import os
        from koios_sentinel.__main__ import main
        from koios_sentinel.jobs import exclusive
        from koios_sentinel.policy import Policy

        self.addCleanup(os.umask, os.umask(0o077))
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            policy = Policy(store)
            args = ['--state-dir', tmp, 'scan', tmp]
            with exclusive(store.directory / 'scan.lock'):
                self.assertEqual(main(args), 3)
                with patch('koios_sentinel.__main__.daily_context', return_value=('a'*32, Path(tmp))):
                    self.assertEqual(main(args), 75)
                    for key in ('maintenance_mode', 'emergency_stop'):
                        policy.control(key, True)
                        self.assertEqual(main(args), 3)
                        policy.control(key, False)
            self.assertEqual(pilot(store)['observed_days'], 0)

    def test_service_identity_and_scope(self):
        scope = [str(Path.home() / 'Downloads'), '/tmp', '/var/tmp']
        with patch.dict('os.environ', INVOCATION_ID='1'*32), patch.object(Path, 'read_text') as read:
            read.return_value = '0::/app/terminal.scope'
            self.assertIsNone(daily_context('clamscan', scope))
            read.return_value = '0::/app/koios-sentinel.service'
            self.assertIsNone(daily_context('custom', scope))
            self.assertIsNone(daily_context('clamscan', ['/tmp']))
            with patch.dict('os.environ', TRIGGER_UNIT='', TRIGGER_TIMER_REALTIME_USEC=''):
                self.assertIsNone(daily_context('clamscan', scope))
            with patch.dict('os.environ', TRIGGER_UNIT='other.timer', TRIGGER_TIMER_REALTIME_USEC='1234'):
                self.assertIsNone(daily_context('clamscan', scope))
            with patch.dict('os.environ', TRIGGER_UNIT='koios-sentinel.timer', TRIGGER_TIMER_REALTIME_USEC='0'):
                self.assertIsNone(daily_context('clamscan', scope))
            with patch.dict('os.environ', TRIGGER_UNIT='koios-sentinel.timer', TRIGGER_TIMER_REALTIME_USEC='1234'):
                self.assertEqual(daily_context('clamscan', scope)[1], Path('/sys/fs/cgroup/app/koios-sentinel.service'))
                read.return_value = '0::/app/terminal.scope'
                self.assertIsNone(daily_context('clamscan', scope))

    def test_attempts_midnight_retries_and_privacy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root)
            (root / 'cpu.stat').write_text('usage_usec 2345\n')
            def save(identifier, stamp, invocation, status='completed', **extra):
                report = dict(schema_version=1, finished_at=stamp, id=identifier, started_at=datetime.fromisoformat(stamp).astimezone().isoformat(),
                              status=status, severity='info', event_type='scan', files_scanned=1,
                              files_discovered=1, skipped=[], errors=[], findings=[], duration_seconds=2,
                              signature=dict(age_hours=3, stale=False), scope=['private-name'], **extra)
                if identifier == 'paused':
                    report['skipped'] = [dict(path='private-name', reason=reason) for reason in (
                        'Heuristics.Limits.Exceeded.MaxFileSize', 'Heuristics.Limits.Exceeded.MaxFileSize',
                        'Heuristics.Limits.Exceeded.MaxScanTime', '[Errno 13] Permission denied: private-name',
                        'special file excluded', 'private-name')]
                if invocation:
                    annotate(report, (invocation, root))
                store.save(report)
                return report
            save('manual', '2026-12-25T10:00', None)
            save('weekly', '2026-12-26T10:00', None, job='weekly_scan')
            save('failed', '2026-12-27T10:00', 'a', 'failed')
            save('paused', '2026-12-28T10:00', 'b', 'incomplete', deferred_reason='battery')
            save('first', '2026-12-29T23:59', 'c', 'failed')
            result = save('retry', '2026-12-30T00:01', 'c')
            summary = pilot(store, date(2026, 12, 30))
            self.assertEqual(summary['observed_days'], 1)
            self.assertIn('2026-12-30', summary['without_usable_scan'])
            self.assertEqual(summary['days']['2026-12-28'][0][0]['gap_counts'], {
                'File size limit': 2, 'Scan time limit': 1, 'Access denied': 1,
                'Excluded or unsupported': 1, 'Other': 1})
            attempts = summary['days']['2026-12-29'][0]
            self.assertEqual(len(attempts), 2)
            self.assertTrue(all(a['timer_confirmed'] for a in attempts))
            self.assertEqual(attempts[-1]['usage'], {'cpu_usec': 2345, 'memory_peak_bytes': None})
            self.assertNotIn('private-name', json.dumps(summary))
            self.assertNotIn('invocation', redacted(result))

    def test_finding_assessments_preserve_scans_and_alerts(self):
        from koios_sentinel.pilot import finding_labels, label_finding
        from koios_sentinel.policy import Policy
        with tempfile.TemporaryDirectory() as temp:
            store = Store(temp)
            policy = Policy(store)
            stamp = datetime.now().astimezone().isoformat()
            report = dict(id='scan-id', started_at=stamp, finished_at=stamp, status='completed',
                event_type='scan', job='daily_scan', invocation='run', files_scanned=2,
                files_discovered=2, duration_seconds=1, errors=[], skipped=[], severity='urgent',
                findings=[dict(path='private-client', signature='secret'), dict(path='private-2',signature='fixture')],
                signature=dict(age_hours=2, stale=False), schema_version=1)
            store.save(report)
            original = redacted(report)
            self.assertEqual(pilot(store)['finding_totals']['unreviewed'], 2)
            label_finding(policy,'scan-id',1,'possible_false_alarm',0)
            label_finding(policy,'scan-id',2,'concern',0)
            summary = pilot(store)
            self.assertEqual(summary['finding_totals'], dict(findings=2,possible_false_alarms=1,concerns=1,unreviewed=0))
            self.assertEqual(summary['observed_days'], 1)
            self.assertNotIn('private-client',json.dumps(summary))
            self.assertNotIn('secret',json.dumps(policy.history()))
            for number, label, revision in [(1,'concern',0),(True,'concern',1),(3,'concern',0),(1,'approve',1)]:
                with self.assertRaises(ValueError):
                    label_finding(policy,'scan-id',number,label,revision)
            label_finding(policy,'scan-id',1,'unreviewed',1)
            self.assertEqual(finding_labels(store,'scan-id')[1], dict(label='unreviewed',revision=2))
            self.assertEqual(store.get('scan-id'), report)
            self.assertEqual(redacted(store.get('scan-id')),original)
            with store.connect() as db:
                self.assertEqual(db.execute('SELECT state FROM alerts').fetchone()[0], 'pending')
                self.assertEqual(db.execute('SELECT count(*) FROM action_requests').fetchone()[0], 0)
                db.execute('DELETE FROM reports')
            self.assertEqual(finding_labels(store,'scan-id'), {})

    def test_manager_restart_evidence_cannot_count_as_daily_scan(self):
        from koios_sentinel.policy import Policy
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            policy = Policy(store)
            self.assertIsNone(pilot(store)['catch_up_verification'])
            result = dict(started='2027-01-01T00:00:00+00:00', missed=1798761597,
                          restarted=1798761599, reports=1, managers=3, checked=1, duplicate=False)
            with store.connect() as db:
                policy._audit(db, 'isolated_manager_catch_up', details=result)
            summary = pilot(store)
            self.assertEqual(summary['catch_up_verification']['delay_seconds'], 1)
            self.assertEqual(summary['observed_days'], 0)
            for change in [dict(duplicate=True), dict(managers=1), dict(checked=0),
                           dict(restarted=result['missed']), dict(started='invalid')]:
                with store.connect() as db:
                    policy._audit(db, 'isolated_manager_catch_up', details=result | change)
                self.assertIsNone(pilot(store)['catch_up_verification'])


class LiveServiceTests(unittest.TestCase):
    def test_running_oneshot_never_exposes_pid_or_untrusted_fields(self):
        from koios_sentinel.pilot import daily_service
        data = ('Id=koios-sentinel.service\nLoadState=loaded\nActiveState=activating\nSubState=start\n'
                'MainPID=123456\nMemoryCurrent=1048576\nCPUUsageNSec=3000000000\n'
                'ExecMainStartTimestamp=@1798790710\nDescription=private\n\n'
                'Id=koios-sentinel.timer\nLoadState=loaded\nActiveState=active\nNextElapseUSecRealtime=\n')
        def run(argv, timeout):
            self.assertIn('--user', argv)
            return dict(ok=True, text=data)
        current = daily_service(run)
        self.assertEqual(current['state'], 'running')
        self.assertEqual(current['memory_bytes'], 1048576)
        self.assertEqual(current['cpu_nsec'], 3000000000)
        self.assertNotIn('private', json.dumps(current))
        self.assertNotIn('123456', json.dumps(current))
        self.assertIsNone(current['next_due'])
        data = data.replace('SubState=start', 'SubState=auto-restart')
        self.assertEqual(daily_service(run)['state'], 'retry pending')
        data = data.replace('auto-restart', 'dead').replace('activating', 'inactive').replace('MainPID=123456','MainPID=0').replace(
            'NextElapseUSecRealtime=', 'NextElapseUSecRealtime=@1798790710')
        current = daily_service(run)
        self.assertEqual(current['state'], 'idle')
        self.assertTrue(current['next_due'])
        self.assertIsNone(current['memory_bytes'])
        self.assertIsNone(current['started'])

    def test_unavailable_manager_and_isolated_store(self):
        from koios_sentinel.pilot import daily_service, pilot_status
        self.assertIsNone(daily_service(lambda *args, **kwargs: dict(ok=False)))
        with tempfile.TemporaryDirectory() as tmp, patch('koios_sentinel.pilot.daily_service') as probe:
            self.assertNotIn('service', pilot_status(Store(tmp)))
            probe.assert_not_called()
