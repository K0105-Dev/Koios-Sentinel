import json
import tempfile
import unittest
from unittest.mock import Mock, patch

from koios_sentinel.jobs import Jobs
from koios_sentinel.maintenance import configure, disable, idle_reason, plan
from koios_sentinel.policy import Action
from koios_sentinel.store import Store
from koios_sentinel.updates import NoUpgrade


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.jobs = Jobs(Store(directory.name), resources=lambda: None, power=lambda: 'battery',
                         clock=lambda: '2027-01-01T03:30:00+00:00')
        self.job = configure(self.jobs, ['app', 'libtest'])['jobs'][0]

    def test_all_sessions_must_be_idle(self):
        manager = dict(session='1', **{'class':'manager'})
        user = dict(session='2', idle=True)
        def check(sessions, since=100000000):
            def runner(argv, **kwargs):
                if 'list-sessions' in argv:
                    return dict(ok=True, text=json.dumps(sessions))
                return dict(ok=True, text=f'IdleHint=yes\nIdleSinceHintMonotonic={since}')
            return idle_reason(runner, lambda: 700)
        self.assertIsNone(check([manager, user]))
        self.assertEqual(check([user, dict(session='3', idle=False)]), 'session_active')
        self.assertEqual(check([user], 100000001), 'recent_activity')
        for sessions in ([manager], [], [{}], [dict(session='--bad', idle=True)]):
            self.assertEqual(check(sessions), 'idle_evidence_unavailable')
        self.assertEqual(check([user], 0), 'idle_evidence_unavailable')

    def test_deferral_does_not_run_weekly_scan(self):
        with patch('koios_sentinel.maintenance.idle_reason', return_value='session_active'):
            self.assertEqual(self.jobs.run()['reason'], 'session_active')
        self.assertEqual(self.jobs.status()['jobs'][0]['next_due'], self.job['next_due'])
        disable(self.jobs)
        self.assertEqual(self.jobs.run()['state'], 'disabled')

    def test_resumed_activity_or_control_change_keeps_work_due(self):
        simulate = Mock(side_effect=NoUpgrade())
        result = plan(self.jobs, self.job, Mock(side_effect=[None, 'session_active']), simulate)
        self.assertEqual(result['state'], 'deferred')
        simulate.assert_called_once()
        def pause(_):
            self.jobs.policy.control('maintenance_mode', True)
            self.jobs.policy.control('maintenance_mode', False)
            raise NoUpgrade()
        self.assertEqual(plan(self.jobs, self.job, lambda: None, pause)['reason'], 'maintenance_mode')
        self.assertEqual(self.jobs.status()['jobs'][0]['next_due'], self.job['next_due'])

    def test_idle_simulation_records_review_only_and_does_not_repeat(self):
        def simulate(name):
            if name == 'libtest':
                raise NoUpgrade()
            return Action('install_update', name, dict(simulation_only=True), 'fixture', requires_elevation=True)
        result = plan(self.jobs, self.job, lambda: None, simulate)
        self.assertEqual(result['next_due'], '2027-01-04T00:00:00+00:00')
        self.assertEqual(self.jobs.run()['state'], 'not_due')
        rows = self.jobs.policy.history()[0]['details']['results']
        self.assertEqual([r['state'] for r in rows], ['review_required', 'no_cached_offer'])
        self.assertFalse(rows[0]['preview']['executable'])
        self.assertEqual(self.jobs.policy.open_requests()['total'], 0)
        self.jobs.configure(['/tmp'])
        self.assertEqual(self.jobs.run()['reason'], 'battery')

    def test_invalid_names_and_unknown_results(self):
        for names in ([], ['--bad'], ['app;exit'], ['flatpak:other:app/id/x86_64/stable'],
                      ['flatpak:user:runtime/id/../stable'], ['flatpak:user:app/id/x86_64/--bad']):
            with self.assertRaises(ValueError):
                configure(self.jobs, names)
        result = plan(self.jobs, self.job, lambda: None, Mock(side_effect=ValueError()))
        self.assertEqual(result['state'], 'incomplete')

    def test_flatpak_checks_require_opt_in_and_recent_inventory(self):
        from koios_sentinel.maintenance import latest_plan
        name = 'flatpak:user:app/org.example.Editor/x86_64/stable'
        store = self.jobs.store
        row = dict(installation='user', name='org.example.Editor', arch='x86_64', branch='stable',
                   state='flatpak_no_offer', active_commit='a'*12, origin='fixture')
        report = dict(event_type='inventory', flatpak_checked={'user':True}, packages={'flatpak':[row]})
        def save(identifier, stamp):
            with store.connect() as db:
                db.execute('INSERT INTO reports VALUES (?,?,?,?,?)', (identifier, stamp, 'completed',
                           'normal', json.dumps(dict(report, id=identifier))))
        def check():
            job, = configure(self.jobs, [name])['jobs']
            plan(self.jobs, job, lambda: None, Mock(side_effect=AssertionError('Unexpected APT simulation')))
            return latest_plan(store)['results'][0]['state']
        with patch('koios_sentinel.maintenance.command') as local:
            save('old', '2026-12-28T00:00:00+00:00')
            store.set_setting('flatpak_checks', True)
            self.assertEqual(check(), 'unverified')
            save('recent', self.jobs.clock())
            store.set_setting('flatpak_checks', False)
            self.assertEqual(check(), 'unverified')
            local.assert_not_called()
            store.set_setting('flatpak_checks', True)
            local.return_value = dict(ok=True, text=name.split(':',2)[2] + ' fixture ' + 'a'*64)
            self.assertEqual(check(), 'no_inventory_offer')
            self.assertEqual(local.call_args.args[0][1], 'info')
            local.return_value = dict(ok=True, text=name.split(':',2)[2] + ' fixture ' + 'b'*64)
            self.assertEqual(check(), 'unverified')

    def test_weekly_review_rechecks_and_rejects_superseded_results(self):
        from koios_sentinel.maintenance import latest_plan, queue_plan
        policy = self.jobs.policy
        def simulate(name):
            return Action('install_update', name, dict(adapter='apt_simulation', simulation_only=True),
                          'Test plan', requires_elevation=True)
        plan(self.jobs, self.job, lambda: None, simulate)
        current = latest_plan(self.jobs.store)
        args = (policy, current['sequence'], 'app', simulate('app').fingerprint())
        with patch('koios_sentinel.maintenance.apt_preview', return_value=simulate('other')):
            with self.assertRaisesRegex(ValueError, 'differ'):
                queue_plan(*args)
        with patch('koios_sentinel.maintenance.apt_preview', side_effect=simulate):
            self.assertEqual(queue_plan(*args)['state'], 'pending')
            with self.assertRaisesRegex(ValueError, 'already queued'):
                queue_plan(*args)
        def changed(name):
            disable(self.jobs)
            return simulate(name)
        with patch('koios_sentinel.maintenance.apt_preview', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'interrupted'):
                queue_plan(policy, current['sequence'], 'libtest', simulate('libtest').fingerprint())
        self.assertIsNone(latest_plan(self.jobs.store))
        self.assertEqual(policy.open_requests()['total'], 1)
