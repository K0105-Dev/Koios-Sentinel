import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from koios_sentinel.alerts import Alerts, notification_text
from koios_sentinel.store import Store, redacted


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name))

    def launch(self, script, *options, alias='Private Editor'):
        return subprocess.run([sys.executable, '-m', 'koios_sentinel', '--state-dir',
            str(self.store.directory), 'watch-app', *options, alias, '--', sys.executable,
            '-c', script, 'private argument'], capture_output=True, text=True, timeout=15)

    def test_status_io_grouping_and_privacy(self):
        for _ in range(2):
            run = self.launch("import sys; print('private output'); print('private error', file=sys.stderr); sys.exit(9)")
            self.assertEqual(run.returncode, 9, run.stderr)
            self.assertEqual(run.stdout, 'private output\n')
            self.assertEqual(run.stderr, 'private error\n')
        self.assertEqual(len(Alerts(self.store).items()), 1)
        with self.store.connect() as db:
            reports = [json.loads(row[0]) for row in db.execute('SELECT body FROM reports')]
            self.assertEqual(db.execute('SELECT count(*) FROM reviews').fetchone()[0], 2)
        self.assertEqual(len(reports), 2)
        self.assertEqual(reports[0]['incident_id'], reports[1]['incident_id'])
        for report in reports:
            self.assertEqual(report['evidence']['main_exit_status'], 9)
            self.assertNotIn('private ', json.dumps(report))
            self.assertNotIn('Private Editor', json.dumps(redacted(report)))
            self.assertIn('returned code 9', notification_text(report, 'urgent_finding')[1])

    def test_signal_and_normal_termination(self):
        self.assertEqual(self.launch('pass').returncode, 0)
        self.assertEqual(self.launch('import os; os.kill(os.getpid(), 15)').returncode, 143)
        self.assertEqual(Alerts(self.store).items(), [])
        self.assertEqual(self.launch('import os; os.kill(os.getpid(), 9)').returncode, 137)
        report = self.store.get(Alerts(self.store).items()[0]['report_id'])
        self.assertEqual(report['evidence']['main_signal'], 9)
        self.assertIn('signal 9', notification_text(report, 'urgent_finding')[1])

    def test_stop_suppresses_observation_and_preserves_status(self):
        self.store.set_setting('emergency_stop', True)
        self.assertEqual(self.launch('raise SystemExit(7)').returncode, 7)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM reports').fetchone()[0], 0)

    def test_network_codes_across_processes_and_grouped_apps(self):
        options = ('--connection-code', '7', '--timeout-code', '28', '--dependency', 'Private share')
        for code in (28, 0, 28):
            self.assertEqual(self.launch(f'raise SystemExit({code})', *options).returncode, code)
            self.assertEqual(self.store.reports(), [])
        self.assertEqual(self.launch('raise SystemExit(28)', *options).returncode, 28)
        first, = self.store.reports()
        self.assertEqual(first['symptom'], 'timeout')
        self.assertIn('Repeated application timeouts', notification_text(first, 'urgent_finding')[1])
        self.assertEqual(self.launch('raise SystemExit(7)', *options, alias='Files').returncode, 7)
        latest, earlier = self.store.reports()
        self.assertEqual(latest['symptom'], 'connection')
        self.assertEqual(latest['incident_id'], earlier['incident_id'])
        self.assertEqual(latest['affected_apps'], ['Files', 'Private Editor'])
        self.assertEqual(len(Alerts(self.store).items()), 1)
        self.assertNotIn('Private share', json.dumps(redacted(latest)))

    def test_timeout_expiration_and_separate_dependencies(self):
        options = ('--timeout-code', '28', '--dependency')
        for label in ('printer', 'files'):
            self.assertEqual(self.launch('raise SystemExit(28)', *options, label).returncode, 28)
        with self.store.connect() as db:
            db.execute("UPDATE application_timeouts SET observed='2000-01-01T00:00:00+00:00'")
        self.assertEqual(self.launch('raise SystemExit(28)', *options, 'files').returncode, 28)
        self.assertEqual(self.store.reports(), [])

    def test_invalid_mapping_prevents_launch(self):
        for options in [('--discovery-code', '1'),
                        ('--discovery-code', '1', '--dependency', 'office', '--connection-code', '1'),
                        ('--timeout-code', '256'), ('--connection-code', '1', '--timeout-code', '1')]:
            run = self.launch("print('ran')", *options)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(run.stdout, '')

    def test_denied_launch_omits_path_and_arguments(self):
        path = self.store.directory / 'private-program'
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o600)
        run = subprocess.run([sys.executable, '-m', 'koios_sentinel', '--state-dir',
            str(self.store.directory), 'watch-app', 'Editor', '--', str(path), 'private argument'],
            capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 126)
        report, = self.store.reports()
        self.assertEqual(report['symptom'], 'permission_denied')
        self.assertTrue(report['evidence']['launch_denied'])
        self.assertNotIn('main_exit_status', report['evidence'])
        self.assertNotIn('private', run.stderr + json.dumps(report))
        self.assertIn('denied application launch', notification_text(report, 'urgent_finding')[1])

    def test_mapped_permission_exit(self):
        run = self.launch('raise SystemExit(13)', '--permission-code', '13')
        self.assertEqual(run.returncode, 13)
        report, = self.store.reports()
        self.assertEqual(report['symptom'], 'permission_denied')
        self.assertEqual(report['evidence']['main_exit_status'], 13)
        self.assertNotIn('launch_denied', report['evidence'])
        self.assertIn('apparmor_denials', report['evidence'])
        self.assertNotIn('apparmor_denials', json.dumps(redacted(report)))

    def test_apparmor_pid_and_time_filter(self):
        from koios_sentinel.incidents import apparmor_denials
        def row(stamp, fields):
            return json.dumps({'__REALTIME_TIMESTAMP': str(stamp),
                'MESSAGE': 'audit: apparmor="DENIED" name="/private pid=123 user" ' + fields})
        def runner(argv):
            self.assertNotIn('private', str(argv))
            return dict(ok=True, text='\n'.join([row(90,'pid=123'), row(101,'pid=123'),
                row(102,'pid=1234'), row(103,'ppid=123'), row(104,'pid=45'), row(210,'pid=123')]))
        self.assertEqual(apparmor_denials(123, 100, 200, runner), 1)
        for result in (dict(ok=False), dict(ok=True, text=''), dict(ok=True, text='{}')):
            self.assertIsNone(apparmor_denials(123, 100, 200, lambda argv: result))
