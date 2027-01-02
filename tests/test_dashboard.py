import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from koios_sentinel.dashboard import DashboardServer
from koios_sentinel.store import Store


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / 'state')
        web = root / 'web'
        web.mkdir()
        (web / 'index.html').write_text('<html>dashboard fixture</html>')
        self.server = DashboardServer(self.store, port=0, token='test-session-token', web_root=web)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, path, auth=True, headers=None, method='GET', data=None):
        combined = {'Authorization': 'Bearer test-session-token'} if auth else {}
        combined.update(headers or {})
        req = Request(self.server.origin + path, headers=combined, method=method, data=data)
        try:
            response = urlopen(req, timeout=3)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, response.read(), response.headers

    def test_scan_control_requires_session_and_respects_pauses(self):
        def post(action, auth=True, **extra):
            return self.request('/api/scan-control', method='POST', auth=auth,
                headers={'Content-Type':'application/json'},
                data=json.dumps(dict(action=action) | extra).encode())[0]
        self.assertEqual(post('start', False), 401)
        self.assertEqual(post('start', path='/'), 400)
        self.assertEqual(post('other'), 400)
        self.assertEqual(post('start'), 400)  # isolated store
        self.store.set_setting('maintenance_mode', True)
        self.assertEqual(post('weekly'), 409)
        self.assertEqual(post('start'), 409)
        self.server.defender_state = self.store.directory
        (self.store.directory / 'stopped').touch()
        self.assertEqual(post('start'), 409)

    def test_review_page_validation(self):
        self.assertEqual(self.request('/api/review-page', auth=False)[0], 401)
        for query in ('page=0', 'page=-1', 'page=5&page=6', 'state=invalid', 'limit=999', 'page='):
            self.assertEqual(self.request('/api/review-page?' + query)[0], 400)
        status, body, _ = self.request('/api/review-page?state=pending&page=1')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['outstanding'], 0)

    def test_queue_revalidates_before_recording_only_one_pending_review(self):
        from unittest.mock import patch
        from koios_sentinel.policy import Action
        from koios_sentinel.updates import inventory_preview
        from koios_sentinel.inventory import collect
        packages = 'Listing...\napp/now 1 amd64 [installed,upgradable to: 2]\n'
        report = collect(self.store, lambda argv: dict(ok=argv[0] == 'apt', text=packages))
        policy = self.server.policy
        action = Action('install_update', 'app', dict(adapter='apt_simulation',
            simulation_only=True, changes=[dict(package='app', installed='1', candidate='2')]),
            'Test plan', requires_elevation=True)
        data = dict(report_id=report['id'], package='app', fingerprint=action.fingerprint())
        def post(auth=True, **extra):
            return self.request('/api/update-request', auth=auth, method='POST',
                headers={'Content-Type':'application/json'}, data=json.dumps(data | extra).encode())[:2]
        self.assertEqual(post(False)[0], 401)
        self.assertEqual(post(approve=True)[0], 400)
        with patch('koios_sentinel.updates.apt_preview', return_value=action):
            self.assertEqual(inventory_preview(policy, report['id'], 'app')['report_id'], report['id'])
            self.assertEqual(post(fingerprint='stale')[0], 400)
            self.assertEqual(policy.open_requests()['total'], 0)
            status, body = post()
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['state'], 'pending')
            self.assertIn(b'already queued', post()[1])
            self.assertEqual(policy.open_requests()['total'], 1)
        def interrupted(*args):
            policy.control('maintenance_mode', True)
            policy.control('maintenance_mode', False)
            return action
        with patch('koios_sentinel.updates.apt_preview', side_effect=interrupted):
            self.assertIn(b'interrupted', post()[1])

    def test_definition_review(self):
        from unittest.mock import patch
        from koios_sentinel.inventory import collect
        from koios_sentinel.updates import inventory_definition_preview
        version = 'ClamAV 1.4.7/123/Tue Jan 02 00:00:00 2024'
        report = collect(self.store, lambda argv: dict(ok=argv[0]=='/usr/bin/clamscan', text=version))
        def post(auth=True, **extra):
            return self.request('/api/definition-preview', auth=auth, method='POST',
                headers={'Content-Type':'application/json'},
                data=json.dumps(dict(report_id=report['id']) | extra).encode())[:2]
        self.assertEqual(post(False)[0], 401)
        self.assertEqual(post(apply=True)[0], 400)
        self.assertEqual(post(report_id='missing')[0], 400)
        with self.server.preview_lock:
            self.assertEqual(post()[0], 409)
        def runner(argv):
            if argv == ['/usr/bin/clamscan', '--version']:
                return dict(ok=True, text=version)
            self.assertEqual(argv[:2], ['/usr/bin/systemctl', 'show'])
            if argv[2] == 'clamav-freshclam-once.timer':
                return dict(ok=True, text='LoadState=loaded\nActiveState=active\nUnitFileState=enabled')
            if argv[2] == 'clamav-freshclam-once.service':
                return dict(ok=True, text='LoadState=loaded\nActiveState=inactive\nResult=success')
            self.assertEqual(argv[2], 'clamav-freshclam.service')
            return dict(ok=True, text='LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled')
        with patch('koios_sentinel.updates.inventory_definition_preview',
                   lambda policy, rid: inventory_definition_preview(policy, rid, runner)):
            status, data = post()
            self.assertEqual(status, 200)
            result = json.loads(data)
            self.assertFalse(result['executable'])
            self.assertEqual(result['freshclam']['startup'], 'disabled')
            self.assertEqual(result['freshclam']['timer'], {'state':'active', 'startup':'enabled'})
            self.assertNotIn('result', result['freshclam']['job'])
            self.assertEqual(self.server.policy.history()[0]['event'], 'definitions_reviewed')
            payload = dict(report_id=report['id'], fingerprint=result['fingerprint'])
            status, queued, _ = self.request('/api/update-request', method='POST',
                headers={'Content-Type':'application/json'}, data=json.dumps(payload).encode())
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(queued)['action']['operation'], 'refresh_definitions')
            version = version.replace('/123/', '/124/')
            self.assertIn(b'Definitions changed', post()[1])
            self.store.set_setting('emergency_stop', True)
            self.assertIn(b'Emergency stop', post()[1])

    def test_reviewed_update_verification(self):
        from unittest.mock import patch
        from koios_sentinel.updates import apt_preview
        policy = self.server.policy
        lines = ['app\t1\tinstall ok installed', '  Installed: 1\n  Candidate: 2', '',
                 '1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst app [1] (2 stable [amd64])\nConf app (2 stable [amd64])', 'app\t1\tamd64']
        action = apt_preview('app', lambda argv: dict(ok=True, text=lines.pop(0)))
        request = policy.request(action)
        url = '/api/reviewed-updates?page=1'
        self.assertEqual(self.request(url, auth=False)[0], 401)
        self.assertEqual(self.request('/api/reviewed-updates?page=0')[0], 400)
        self.assertEqual(json.loads(self.request(url)[1])['total'], 0)
        def post(auth=True, **extra):
            body = dict(request_id=request['id'], fingerprint=request['fingerprint'])
            body.update(extra)
            return self.request('/api/update-verify', auth=auth, method='POST',
                headers={'Content-Type':'application/json'}, data=json.dumps(body).encode())[0]
        self.assertEqual(post(), 400)
        with patch('koios_sentinel.updates.apt_preview', return_value=action):
            policy.decide(request['id'], request['fingerprint'], True)
        item, = json.loads(self.request(url)[1])['items']
        self.assertEqual(item['target'], 'app')
        self.assertIsNone(item['last_check'])
        self.assertEqual(post(False), 401)
        self.assertEqual(post(install=True), 400)
        self.assertEqual(post(fingerprint='changed'), 400)
        with self.server.preview_lock:
            self.assertEqual(post(), 409)
        policy.control('maintenance_mode', True)
        self.assertEqual(post(), 400)
        policy.control('maintenance_mode', False)
        with patch('koios_sentinel.updates.installed_versions', return_value=[dict(state='prior_version')]):
            self.assertEqual(post(), 200)
        self.assertTrue(json.loads(self.request(url)[1])['items'][0]['last_check'])

    def test_weekly_review_api_accepts_only_current_simulated_plan(self):
        from unittest.mock import patch
        from koios_sentinel.maintenance import configure, plan
        from koios_sentinel.policy import Action
        jobs = self.server.jobs
        jobs.resources = lambda: None
        job = configure(jobs, ['editor'])['jobs'][0]
        action = Action('install_update', 'editor', dict(adapter='apt_simulation',
                        simulation_only=True, changes=[]), 'fixture', requires_elevation=True)
        plan(jobs, job, idle=lambda: None, simulate=lambda name: action)
        current = json.loads(self.request('/api/jobs')[1])['weekly_plan']
        data = dict(sequence=current['sequence'], package='editor', fingerprint=action.fingerprint())
        def post(auth=True, **extra):
            return self.request('/api/weekly-request', auth=auth, method='POST',
                headers={'Content-Type':'application/json'}, data=json.dumps(data | extra).encode())
        self.assertEqual(post(False)[0], 401)
        self.assertEqual(post(approve=True)[0], 400)
        with patch('koios_sentinel.maintenance.apt_preview', return_value=action) as simulate:
            self.assertEqual(post(package='other')[0], 400)
            self.assertEqual(post(sequence='stale')[0], 400)
            simulate.assert_not_called()
            status, body, _ = post()
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['state'], 'pending')
            simulate.assert_called_once_with('editor')

    def test_flatpak_request_binds_the_displayed_fingerprint(self):
        from unittest.mock import patch
        from koios_sentinel.policy import Action
        ref = 'app/org.example.Reader/x86_64/stable'
        scope = dict(report_id='inventory', installation='user', ref=ref)
        def post(name, **extra):
            return self.request('/api/flatpak-' + name, method='POST',
                headers={'Content-Type':'application/json'}, data=json.dumps(scope | extra).encode())[0]
        action = Action('install_update', ref, dict(adapter='flatpak_review'), 'test')
        self.assertEqual(post('preview'), 400)
        with patch('koios_sentinel.updates.flatpak_preview', return_value=action) as probe:
            self.assertEqual(post('preview', origin='other'), 400)
            probe.assert_not_called()
            self.assertEqual(post('preview'), 200)
            probe.assert_called_once_with(self.store, **scope)
            self.assertEqual(post('request', fingerprint='stale'), 400)
            self.assertEqual(post('request', fingerprint=action.fingerprint()), 200)
            self.assertEqual(post('request', fingerprint=action.fingerprint()), 400)
        self.assertEqual(self.server.policy.open_requests()['total'], 1)

    def test_offer_preview(self):
        from unittest.mock import patch
        from koios_sentinel.inventory import collect
        from koios_sentinel.updates import apt_preview
        packages = 'Listing...\napp/now 1 amd64 [installed,upgradable to: 2]\n'
        report = collect(self.store, lambda argv: dict(ok=argv[0] == 'apt', text=packages))
        def post(auth=True, **fields):
            payload = dict(report_id=report['id'], package='app')
            payload.update(fields)
            return self.request('/api/update-preview', auth=auth, method='POST',
                                headers={'Content-Type': 'application/json'},
                                data=json.dumps(payload).encode())[:2]
        self.assertEqual(post(False)[0], 401)
        self.assertEqual(post(install=True)[0], 400)
        with self.server.preview_lock:
            self.assertEqual(post()[0], 409)
        def plan(version):
            lines = ['app\t1\tinstall ok installed', '  Installed: 1\n  Candidate: ' + version, '',
                     f'1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst app [1] ({version} stable [amd64])\nConf app ({version} stable [amd64])', 'app\t1\tamd64']
            return apt_preview('app', lambda argv: dict(ok=True, text=lines.pop(0)))
        with patch('koios_sentinel.updates.apt_preview') as probe:
            self.assertEqual(post(package='unknown')[0], 400)
            probe.assert_not_called()
            probe.return_value = plan('3')
            self.assertIn(b'versions changed', post()[1])
            probe.return_value = plan('2')
            status, body = post()
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(body)['executable'])
            self.assertEqual(self.server.policy.history()[0]['event'], 'update_simulated')
            self.server.policy.control('emergency_stop', True)
            self.assertIn(b'Emergency stop', post()[1])
            self.assertEqual(probe.call_count, 2)

    def test_requires_token_and_checks_host_origin(self):
        self.assertEqual(self.request('/api/reports', auth=False)[0], 401)
        self.assertEqual(self.request('/api/status', headers={'Authorization': 'Bearer wrong'})[0], 401)
        self.assertEqual(self.request('/api/status', headers={'Host': 'attacker.invalid'})[0], 403)
        self.assertEqual(self.request('/api/status', headers={'Origin': 'https://attacker.invalid'})[0], 403)
        self.assertEqual(self.request('/api/status', headers={'Sec-Fetch-Site': 'cross-site'})[0], 403)
        code, body, headers = self.request('/api/status')
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(body)['cloud_review_enabled'])
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])

    def test_discovery_requires_auth_and_respects_stop(self):
        def post(auth=True, **extra):
            return self.request('/api/diagnose', method='POST', auth=auth,
                headers={'Content-Type':'application/json'},
                data=json.dumps(dict(application='Printing', dependency='private-alias') | extra).encode())
        self.assertEqual(post(False)[0], 401)
        self.assertEqual(post(command='repair')[0], 400)
        self.assertEqual(post(application='other')[0], 400)
        self.store.set_setting('emergency_stop', True)
        self.assertEqual(post()[0], 409)
        self.assertFalse(self.store.reports())
        self.store.set_setting('emergency_stop', False)
        code, data, _ = post()
        self.assertEqual(code, 200)
        report = self.store.get(json.loads(data)['id'])
        self.assertEqual(report['dependency'], 'private-alias')
        self.assertNotIn(b'private-alias', self.request('/api/reports')[1])

        def recheck(auth=True, **extra):
            return self.request('/api/recheck', method='POST', auth=auth,
                headers={'Content-Type':'application/json'},
                data=json.dumps({'report_id': report['id']} | extra).encode())
        self.assertEqual(recheck(False)[0], 401)
        self.assertEqual(recheck(command='restart')[0], 400)
        self.assertEqual(recheck(report_id='missing')[0], 400)
        with self.server.recheck_lock:
            self.assertEqual(recheck()[0], 409)
        status, response, _ = recheck()
        self.assertEqual(status, 200)
        self.assertEqual(self.store.get(json.loads(response)['id'])['recheck_of'], report['id'])
        self.store.set_setting('emergency_stop', True)
        self.assertEqual(recheck()[0], 409)

    def test_open_requests_allow_denial_only(self):
        from koios_sentinel.policy import Action
        proposal = self.server.policy.request(Action('install_update','fixture',{},'review'))
        def decide(auth=True, **extra):
            payload = dict(id=proposal['id'],fingerprint=proposal['fingerprint'],decision='deny')
            return self.request('/api/requests/decline', method='POST', auth=auth,
                headers={'Content-Type':'application/json'}, data=json.dumps(payload | extra).encode())[0]
        self.assertEqual(self.request('/api/requests',auth=False)[0],401)
        self.assertEqual(self.request('/api/requests?page=-1')[0],400)
        self.assertEqual(json.loads(self.request('/api/requests')[1])['total'],1)
        self.assertEqual(decide(False),401)
        self.assertEqual(decide(decision='approve'),400)
        self.assertEqual(decide(decision='revoke'),400)
        self.assertEqual(decide(fingerprint='old'),400)
        self.assertEqual(decide(execute=True),400)
        self.assertEqual(decide(),200)
        self.assertEqual(decide(),400)
        self.assertEqual(self.server.policy.get(proposal['id'])['state'],'denied')
        self.server.defender_state = self.store.directory
        self.assertEqual(decide(),405)

    def test_linux_controls_reject_stale_resume_and_cancel_approvals(self):
        from koios_sentinel.policy import Action
        def post(action, auth=True, **extra):
            return self.request('/api/observation-control', method='POST', auth=auth,
                headers={'Content-Type':'application/json'},
                data=json.dumps(dict(action=action) | extra).encode())[0]
        def status():
            return json.loads(self.request('/api/status')[1])
        policy = self.server.policy
        request = policy.request(Action('install_update', 'fixture', {}, 'test'))
        policy.decide(request['id'], request['fingerprint'], True)
        self.assertEqual(post('stop', False), 401)
        self.assertEqual(post('approve'), 400)
        self.assertEqual(post('stop', path='fixture'), 400)
        self.assertEqual(post('maintenance_on'), 200)
        self.assertEqual(post('stop'), 200)
        self.assertEqual(policy.get(request['id'])['state'], 'cancelled')
        old = status()['pause_ids']
        policy.control('emergency_stop', True)
        self.assertEqual(post('resume'), 400)
        self.assertEqual(post('resume', pause_id=old['emergency_stop']), 400)
        self.assertTrue(status()['emergency_stop'])
        self.assertEqual(post('resume', pause_id=status()['pause_ids']['emergency_stop']), 200)
        self.assertTrue(status()['maintenance_mode'])
        self.assertEqual(post('maintenance_off', pause_id=old['maintenance_mode']), 200)
        self.assertEqual(status()['pause_ids'], {})
        self.assertEqual(policy.get(request['id'])['state'], 'cancelled')
        self.server.defender_state = self.store.directory
        self.assertEqual(post('stop'), 405)

    def test_defender_controls_only_in_windows_viewer(self):
        from unittest.mock import patch
        def post(action, auth=True, **extra):
            return self.request('/api/defender-control', method='POST', auth=auth,
                headers={'Content-Type':'application/json'},
                data=json.dumps(dict(action=action) | extra).encode())[0]
        self.assertEqual(post('stop'), 405)
        self.server.defender_state = self.store.directory
        marker = self.store.directory / 'stopped'
        self.assertEqual(post('stop', False), 401)
        self.assertEqual(post('scan'), 400)
        self.assertEqual(post('stop', path='/tmp'), 400)
        self.assertFalse(marker.exists())
        self.assertEqual(post('stop'), 200)
        self.assertTrue(marker.exists())
        with patch.object(Path, 'open', side_effect=PermissionError):
            self.assertEqual(post('resume'), 409)
        self.assertTrue(marker.exists())
        self.assertEqual(post('resume'), 200)
        self.assertFalse(marker.exists())
        self.assertEqual([entry['details']['action'] for entry in self.server.policy.history()], ['resume', 'stop'])

    def test_offline_endpoints_and_no_mutation(self):
        for path in ('reports', 'reviews', 'audit', 'holds', 'alerts'):
            self.assertEqual(json.loads(self.request('/api/' + path)[1]), [])
        self.assertEqual(self.request('/api/reports/missing')[0], 404)
        self.assertEqual(self.request('/api/execute', method='POST')[0], 405)
        self.assertEqual(self.request('/api/missing')[0], 404)

    def test_alert_controls_require_auth_and_cannot_authorize_actions(self):
        from koios_sentinel.events import new_report, finish_report
        report = new_report('integrity', [], 'files')
        report.update(severity='urgent', change_counts={})
        self.store.save(finish_report(report))
        alert_id = self.server.alerts.items()[0]['id']
        path = '/api/alerts/' + alert_id
        headers = {'Content-Type': 'application/json'}
        data = b'{"action":"dismiss"}'
        self.assertEqual(self.request(path, auth=False, headers=headers, method='POST', data=data)[0], 401)
        self.assertEqual(self.request(path, headers=headers | {'Origin':'https://attacker.invalid'}, method='POST', data=data)[0], 403)
        self.assertEqual(self.request(path, headers=headers, method='POST', data=b'{"action":"approve"}')[0], 400)
        self.assertEqual(self.request(path, headers=headers, method='POST', data=b'{"action":"snooze","minutes":0}')[0], 400)
        self.assertEqual(self.request(path, headers=headers, method='POST', data=b' ' * 1025)[0], 413)
        self.assertEqual(self.request(path, headers=headers, method='POST', data=data)[0], 200)
        self.assertEqual(self.server.alerts.items(), [])
        self.assertIsNotNone(self.store.get(report['id']))

    def test_static_assets_do_not_leak_token_or_files(self):
        code, body, _ = self.request('/', auth=False)
        self.assertEqual(code, 200)
        self.assertNotIn(b'test-session-token', body)
        self.assertEqual(self.request('/%2e%2e/state/sentinel.sqlite3')[0], 404)


if __name__ == '__main__':
    unittest.main()
