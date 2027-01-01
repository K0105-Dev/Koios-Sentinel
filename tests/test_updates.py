from pathlib import Path
import hashlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.policy import Policy, classify
from koios_sentinel.store import Store
from koios_sentinel.updates import apt_preview, cached_archives


class UpdateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.policy = Policy(Store(Path(directory.name)))
        self.plan = """1 upgraded, 1 newly installed, 0 to remove and 2 not upgraded.
Inst app [1] (2 stable [amd64])
Inst dependency (3 stable [amd64])
Conf dependency (3 stable [amd64])
Conf app (2 stable [amd64])"""
        self.calls = []

    def run_command(self, argv):
        self.calls.append(argv)
        if argv[0].endswith('dpkg-query'):
            return dict(ok=True, text='app\t1\tinstall ok installed')
        if argv[0].endswith('apt-cache'):
            return dict(ok=True, text='app:\n  Installed: 1\n  Candidate: 2\n')
        if argv[0].endswith('dpkg'):
            return dict(ok=True)
        self.assertEqual(argv, ['/usr/bin/apt-get', '--simulate', '--no-remove', '--only-upgrade', 'install', 'app=2'])
        return dict(ok=True, text=self.plan)

    def test_plan_is_administrative_and_records_previous_versions(self):
        action = apt_preview('app', self.run_command)
        self.assertEqual(classify(action)['level'], 'administrative')
        self.assertTrue(action.parameters['simulation_only'])
        self.assertEqual([r['installed'] for r in action.parameters['changes']], ['1', None])
        self.assertFalse(self.policy.preview(action)['executable'])

    def test_empty_dependency_marker_only(self):
        self.plan = self.plan.replace('Inst app [1] (2 stable [amd64])', 'Inst app [1] (2 stable [amd64]) []')
        self.assertEqual(len(apt_preview('app', self.run_command).parameters['changes']), 2)
        self.plan = self.plan.replace(' []', ' [unknown]')
        with self.assertRaises(ValueError):
            apt_preview('app', self.run_command)

    def test_cache_requires_exact_metadata_and_binds_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            control = root / 'build/DEBIAN/control'
            control.parent.mkdir(parents=True)
            control.parent.chmod(0o755)
            path = root / 'app_1%3a2_amd64.deb'
            row = dict(package='app', installed='1:2')
            def check():
                cached_archives([row], lambda _: dict(ok=True, text='app\t1:2\tamd64\n'), root)
                return row['archive']
            self.assertEqual(check()['state'], 'missing')
            path.symlink_to(control)
            self.assertEqual(check()['state'], 'unverified')
            path.unlink()
            for name in ('other', 'app'):
                control.write_text(f'Package: {name}\nVersion: 1:2\nArchitecture: amd64\n'
                                   'Maintainer: Test <test@example.invalid>\nDescription: Fixture\n')
                subprocess.run(['dpkg-deb', '--build', root / 'build', path], check=True, capture_output=True)
                if name == 'other':
                    self.assertEqual(check()['state'], 'unverified')
            self.assertEqual(check(), dict(state='matched', architecture='amd64',
                                           sha256=hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_changed_archive_digest_invalidates_review(self):
        action = apt_preview('app', self.run_command)
        archive = dict(state='matched', architecture='amd64', sha256='a'*64)
        action.parameters['changes'][0]['archive'] = archive
        req = self.policy.request(action)
        archive['sha256'] = 'b'*64
        with patch('koios_sentinel.updates.apt_preview', return_value=action):
            decision = self.policy.decide(req['id'], req['fingerprint'], True)
        self.assertEqual(decision['state'], 'invalidated')

    def test_changed_dependency_invalidates_and_cannot_be_reused(self):
        request = self.policy.request(apt_preview('app', self.run_command))
        self.plan = self.plan.replace('(3 stable', '(4 stable')
        with patch('koios_sentinel.updates.apt_preview', return_value=apt_preview('app', self.run_command)):
            result = self.policy.decide(request['id'], request['fingerprint'], True)
        self.assertEqual(result['state'], 'invalidated')
        self.assertEqual(self.policy.history()[0]['event'], 'action_invalidated')
        with self.assertRaises(ValueError):
            self.policy.decide(request['id'], request['fingerprint'], True)

    def test_unavailable_recheck_and_denial(self):
        action = apt_preview('app', self.run_command)
        with patch('koios_sentinel.updates.apt_preview', side_effect=ValueError('missing')) as probe:
            for approve, state in [(False, 'denied'), (True, 'invalidated')]:
                req = self.policy.request(action)
                self.assertEqual(self.policy.decide(req['id'], req['fingerprint'], approve)['state'], state)
            probe.assert_called_once()

    def test_invalid_targets_and_incomplete_transactions(self):
        for name in ('--option', 'app=2', 'app*', '../app', 'app other'):
            with self.assertRaises(ValueError):
                apt_preview(name, self.run_command)
        self.assertEqual(self.calls, [])
        valid = self.plan
        for plan in (valid + '\nRemv pkg [1]', valid.replace('1 newly', '2 newly'),
                     valid.split('Conf')[0], valid.replace('[1]', '[4]')):
            self.plan = plan
            with self.assertRaises(ValueError):
                apt_preview('app', self.run_command)

    def test_stop_blocks_decision_even_for_new_request(self):
        self.policy.control('emergency_stop', True)
        req = self.policy.request(apt_preview('app', self.run_command))
        with patch('koios_sentinel.updates.apt_preview', return_value=apt_preview('app', self.run_command)):
            self.assertEqual(self.policy.decide(req['id'], req['fingerprint'], True)['state'], 'cancelled')

    def test_unconfigured_or_unknown_database_blocks_preview(self):
        for text in ['', 'app\t1\tinstall ok half-configured', 'other\t3\tinstall reinstreq installed']:
            def runner(argv):
                self.assertEqual(argv[0], '/usr/bin/dpkg-query')
                return dict(ok=True, text=text)
            with self.assertRaises(ValueError):
                apt_preview('app', runner)

    def test_definition_review_rechecks_exact_version_without_downloading(self):
        from koios_sentinel.updates import definition_preview
        def probe(argv):
            self.assertEqual(argv, ['/usr/bin/clamscan', '--version'])
            return dict(ok=True, text=f'ClamAV 1.4.7/{version}/Tue Jan 02 00:00:00 2024')
        version = 123
        action = definition_preview(probe)
        self.assertEqual(classify(action)['level'], 'administrative')
        self.assertFalse(self.policy.preview(action)['executable'])
        request = self.policy.request(action)
        version = 124
        with patch('koios_sentinel.updates.definition_preview', return_value=definition_preview(probe)):
            result = self.policy.decide(request['id'], request['fingerprint'], True)
        self.assertEqual(result['state'], 'invalidated')
        with self.assertRaises(ValueError):
            definition_preview(lambda argv: dict(ok=True, text='ClamAV 1/123/unknown'))

    def test_verify_exact_review_without_install_or_reuse(self):
        from koios_sentinel.updates import verify_update
        action = apt_preview('app', self.run_command)
        req = self.policy.request(action)
        def snapshot(argv):
            self.assertEqual(argv[0], '/usr/bin/dpkg-query')
            return dict(ok=True, text='app\tamd64\t2\tinstall ok installed\n'
                        'dependency\ti386\t3\tinstall ok installed\n')
        with self.assertRaises(ValueError):
            verify_update(self.policy, req['id'], snapshot)
        with patch('koios_sentinel.updates.apt_preview', return_value=action):
            self.policy.decide(req['id'], req['fingerprint'], True)
        marker = self.policy.store.directory / 'reboot'
        marker.touch()
        result = verify_update(self.policy, req['id'], snapshot, marker)
        self.assertFalse(result['verified'])
        self.assertEqual(result['restart'], 'requested')
        self.assertEqual([row['state'] for row in result['checks']], ['matched', 'absent'])
        self.assertEqual(self.policy.history()[0]['details'], result)
        self.assertEqual(self.policy.get(req['id'])['state'], 'approved')
        def interrupted(argv):
            self.policy.control('emergency_stop', True)
            self.policy.control('emergency_stop', False)
            return snapshot(argv)
        with self.assertRaises(ValueError):
            verify_update(self.policy, req['id'], interrupted)

    def test_verify_dpkg_transaction_in_disposable_root(self):
        from koios_sentinel import package_drill as drill
        from koios_sentinel.updates import verify_update
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drill.prepare(root)
            def snapshot(argv):
                self.assertEqual(argv[0], '/usr/bin/dpkg-query')
                return dict(ok=True, text=drill.run(root, 'dpkg-query',
                    '--admindir=/work/root/var/lib/dpkg', *argv[1:]))
            self.plan = ('1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n'
                         'Inst koios-drill [1] (2 fixture [all])\nConf koios-drill (2 fixture [all])')
            def simulation(argv):
                if argv[0].endswith('apt-get'):
                    return dict(ok=True, text=self.plan)
                return self.run_command(argv)
            action = apt_preview(drill.NAME, simulation)
            req = self.policy.request(action)
            with patch('koios_sentinel.updates.apt_preview', return_value=action):
                self.policy.decide(req['id'], req['fingerprint'], True)
            def check(state):
                result = verify_update(self.policy, req['id'], snapshot, root / 'reboot')
                self.assertEqual(result['checks'][0]['state'], state)
                self.assertEqual(result['verified'], state == 'matched')
                self.assertEqual(result['restart'], 'unknown')
            check('prior_version')
            drill.install(root, '2', unpack=True)
            check('needs_attention')
            drill.install(root, '2')
            check('matched')
            drill.install(root, '1')
            check('prior_version')

    def test_definition_review_checks_serial_and_freshness(self):
        from datetime import datetime, timedelta
        from koios_sentinel.updates import definition_preview, reviewed_updates, verify_update
        def version(serial, hours):
            def probe(argv):
                self.assertEqual(argv, ['/usr/bin/clamscan', '--version'])
                stamp = datetime.now() - timedelta(hours=hours)
                return dict(ok=True, text=f'ClamAV 1.4.7/{serial}/{stamp:%a %b %d %H:%M:%S %Y}')
            return probe

        action = definition_preview(version(123, 60))
        req = self.policy.request(action)
        with self.assertRaises(ValueError):
            verify_update(self.policy, req['id'], version(124, 1))
        with patch('koios_sentinel.updates.definition_preview', return_value=action):
            self.policy.decide(req['id'], req['fingerprint'], True)
        for serial, hours, state, passed in [
                (123, 1, 'unchanged', False), (122, 1, 'regressed', False),
                (124, 49, 'advanced', False), (124, -1, 'advanced', False),
                (124, 1, 'advanced', True)]:
            result = verify_update(self.policy, req['id'], version(serial, hours))
            self.assertEqual((result['state'], result['verified']), (state, passed))
            self.assertEqual(self.policy.history()[0]['details'], result)
        item = reviewed_updates(self.policy.store, 1)['items'][0]
        self.assertEqual(item['operation'], 'refresh_definitions')
        self.assertTrue(item['last_check'])
        self.policy.control('maintenance_mode', True)
        with self.assertRaises(ValueError):
            verify_update(self.policy, req['id'], version(125, 1))
