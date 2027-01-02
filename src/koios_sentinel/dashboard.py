"""Loopback-only dashboard with per-process bearer authentication."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import secrets
from threading import Lock
from urllib.parse import parse_qsl, unquote, urlsplit

from .alerts import Alerts
from .scan_control import manage
from .devices import devices, snapshot, unique_fields
from .policy import CONTROLS, Policy
from .review import ReviewQueue
from .store import redacted


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, store, port=8765, token=None, web_root=None, defender_state=None):
        self.store = store
        self.control_lock = Lock()
        self.preview_lock = Lock()
        self.recheck_lock = Lock()
        self.policy = Policy(store)
        self.reviews = ReviewQueue(store)
        self.alerts = Alerts(store)
        self.defender_state = defender_state
        self.jobs = None
        if defender_state is None:
            from .jobs import Jobs
            self.jobs = Jobs(store)
        self.token = token or secrets.token_urlsafe(32)
        self.web_root = Path(web_root) if web_root else Path(__file__).parent / 'web'
        super().__init__(('127.0.0.1', port), Handler)
        self.origin = f'http://127.0.0.1:{self.server_port}'

    @property
    def launch_url(self):
        return self.origin + '/#token=' + self.token


class Handler(BaseHTTPRequestHandler):
    server_version = 'KoiosSentinel'

    def log_message(self, format, *args):
        # URLs/tokens and private report contents must not enter access logs.
        pass

    def send_body(self, status, body, content_type='application/json'):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def check_origin(self):
        expected = f'127.0.0.1:{self.server.server_port}'
        if self.headers.get('Host') != expected:
            self.send_body(403, {'error': 'Invalid host'})
            return False
        origin = self.headers.get('Origin')
        if origin and origin != self.server.origin:
            self.send_body(403, {'error': 'Invalid origin'})
            return False
        if self.headers.get('Sec-Fetch-Site') == 'cross-site':
            self.send_body(403, {'error': 'Cross-site requests are not allowed'})
            return False
        return True

    def authenticated(self):
        supplied = self.headers.get('Authorization', '')
        if not secrets.compare_digest(supplied.encode(), ('Bearer ' + self.server.token).encode()):
            self.send_body(401, {'error': 'Open the dashboard with the session link from the CLI'})
            return False
        return True

    def do_GET(self):
        if not self.check_origin():
            return
        path = unquote(urlsplit(self.path).path)
        if path.startswith('/api/'):
            if not self.authenticated():
                return
            store = self.server.store
            if path == '/api/status':
                if self.server.defender_state is None:
                    from .inventory import review_summary
                flags = self.server.policy.control_snapshot()
                epochs = {key: flags.get(key + '_epoch', 'legacy') for key in ('emergency_stop', 'maintenance_mode')
                          if flags.get(key)} if self.server.defender_state is None else None
                self.send_body(200, {'mode': 'observation', 'defender_controls': self.server.defender_state is not None,
                    'scan_control': manage(self.server),
                    'software_review': review_summary(store) if self.server.defender_state is None else None,
                    'diagnostics_available': self.server.defender_state is None,
                    'emergency_stop': ((self.server.defender_state / 'stopped').exists()
                        if self.server.defender_state is not None else flags.get('emergency_stop', False)),
                    'maintenance_mode': flags.get('maintenance_mode', False), 'pause_ids': epochs,
                    'cloud_review_enabled': self.server.reviews.status()['enabled'],
                    'review_provider': self.server.reviews.status()['provider']})
            elif path == '/api/devices':
                self.send_body(200, devices(store))
            elif path == '/api/reports':
                self.send_body(200, [redacted(r) for r in store.reports(100)])
            elif path.startswith('/api/reports/'):
                report = store.get(path.removeprefix('/api/reports/'))
                if report and report['event_type'] == 'scan' and self.server.defender_state is None:
                    from .pilot import finding_labels
                    report['finding_labels'] = finding_labels(store, report['id'])
                if report and report['event_type'] == 'incident' and self.server.defender_state is None:
                    from .incidents import Incidents
                    report['outcomes'] = Incidents(store).history(report)
                    with store.connect() as db:
                        discovery = db.execute('SELECT state,attempts,updated FROM discovery_runs WHERE incident=? AND host=?',
                                               (report['incident_id'], report['dependency'])).fetchone()
                        if discovery:
                            report['discovery_refresh'] = dict(state=discovery[0], attempts=discovery[1], updated=discovery[2])
                        report['related'] = [dict(id=row[0], app=row[1], observed=row[2], recheck=row[3] == "recheck") for row in db.execute(
                            'SELECT report, app, observed, grouping FROM incident_events WHERE incident=? ORDER BY observed DESC LIMIT 100',
                            (report['incident_id'],))]
                self.send_body(200 if report else 404, report or {'error': 'Report not found'})
            elif path == '/api/jobs':
                if self.server.jobs:
                    from .pilot import pilot_status
                    from .watchdog import watcher_status
                    from .maintenance import latest_plan
                    self.send_body(200, {**self.server.jobs.status(), 'pilot': pilot_status(store),
                                         'weekly_plan': latest_plan(store), 'integrity_watchers': watcher_status(store)})
                else:
                    self.send_body(200, {'jobs': [], 'runs': []})
            elif path == '/api/alerts':
                self.send_body(200, self.server.alerts.items())
            elif path == '/api/holds':
                self.send_body(200, store.held_reports())
            elif path == '/api/review-page':
                try:
                    pairs = parse_qsl(urlsplit(self.path).query, strict_parsing=True,
                                      max_num_fields=2, keep_blank_values=True)
                    params = dict(pairs)
                    if len(params) != len(pairs) or set(params) - {'state', 'page'}:
                        raise ValueError
                    number = params.get('page', '1')
                    if not number.isascii() or not number.isdecimal():
                        raise ValueError
                    page = self.server.reviews.page(params.get('state', 'all'), int(number))
                except ValueError:
                    self.send_body(400, {'error': 'Invalid review page'})
                    return
                self.send_body(200, page)
            elif path == '/api/reviews':
                self.send_body(200, self.server.reviews.items())
            elif path in ('/api/requests', '/api/reviewed-updates') and self.server.defender_state is None:
                from .updates import reviewed_updates
                try:
                    query = dict(parse_qsl(urlsplit(self.path).query, strict_parsing=True, max_num_fields=1))
                    if set(query) - {'page'}:
                        raise ValueError
                    number = int(query.get('page', '1'))
                    result = (reviewed_updates(self.server.store, number) if path == '/api/reviewed-updates'
                              else self.server.policy.open_requests(number))
                except ValueError:
                    self.send_body(400, {'error': 'Invalid request page'})
                    return
                self.send_body(200, result)
            elif path == '/api/audit':
                self.send_body(200, self.server.policy.history())
            else:
                self.send_body(404, {'error': 'Not found'})
            return
        root = self.server.web_root.resolve()
        target = (root / (path.lstrip('/') or 'index.html')).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            self.send_body(404, {'error': 'Dashboard assets missing; build the frontend first' if path == '/' else 'Not found'})
            return
        self.send_body(200, target.read_bytes(), mimetypes.guess_type(target.name)[0] or 'application/octet-stream')

    def do_POST(self):
        if not self.check_origin() or not self.authenticated():
            return
        path = unquote(urlsplit(self.path).path)
        diagnose = path in ('/api/diagnose', '/api/recheck', '/api/incident-outcome') and self.server.defender_state is None
        preview = path in ('/api/flatpak-preview', '/api/flatpak-request', '/api/update-preview', '/api/definition-preview', '/api/update-request', '/api/weekly-request', '/api/update-verify') and self.server.defender_state is None
        control = path == '/api/defender-control' and self.server.defender_state is not None
        linux_control = path == '/api/observation-control' and self.server.defender_state is None
        device = path in ('/api/devices/export', '/api/devices/import', '/api/devices/forget')
        decline = path == '/api/requests/decline' and self.server.defender_state is None
        label = path == '/api/finding-label' and self.server.defender_state is None
        scan = path == '/api/scan-control'
        if not scan and not label and not decline and not device and not linux_control and not control and not diagnose and not preview and not path.startswith('/api/alerts/'):
            self.send_body(405, {'error': 'No host-changing endpoint is available'})
            return
        if self.headers.get('Content-Type') != 'application/json' or self.headers.get('Transfer-Encoding'):
            self.send_body(400, {'error': 'A bounded JSON request is required'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 1 <= length <= 1024:
                self.send_body(413, {'error': 'Request size must be between 1 and 1024 bytes'})
                return
            self.connection.settimeout(5)
            body = json.loads(self.rfile.read(length), object_pairs_hook=unique_fields)
            if scan:
                if not isinstance(body, dict) or set(body) != {'action'} or body['action'] == 'status':
                    raise ValueError('Choose one scan control')
                with self.server.control_lock:
                    state = self.server.defender_state
                    paused = ((state / 'stopped').exists() if state is not None else
                              any(self.server.store.setting(k, False) for k in ('maintenance_mode', 'emergency_stop')))
                    if paused:
                        self.send_body(409, {'error': 'Resume observation before managing scans.'})
                        return
                    result = manage(self.server, body['action'])
                    if not result:
                        raise ValueError('Installed scan task unavailable')
                    self.send_body(200, result)
                return
            if label:
                from .pilot import label_finding
                if not isinstance(body, dict) or set(body) != {'report_id','finding','label','revision'}:
                    raise ValueError('Choose one scan finding')
                self.send_body(200, label_finding(self.server.policy, **body))
                return
            if decline:
                if (not isinstance(body, dict) or set(body) != {'id','fingerprint','decision'}
                        or not all(isinstance(v, str) and 0 < len(v) <= 128 for v in body.values())
                        or body['decision'] not in ('deny','revoke')):
                    raise ValueError('Choose an exact request to deny or revoke')
                if body['decision'] == 'deny':
                    result = self.server.policy.decide(body['id'], body['fingerprint'], False)
                else:
                    result = self.server.policy.revoke_move(body['id'], body['fingerprint'])
                self.send_body(200, {'state': result['state']})
                return
            if device:
                if path == '/api/devices/import':
                    if not isinstance(body, dict):
                        raise ValueError('Choose a Koios status file')
                    result = devices(self.server.store, incoming=body)
                elif not isinstance(body, dict) or set(body) != {'alias'} or not isinstance(body['alias'], str):
                    raise ValueError('Choose a device alias')
                elif path == '/api/devices/export':
                    result = snapshot(self.server.store, body['alias'], self.server.defender_state)
                else:
                    result = devices(self.server.store, forget=body['alias'])
                self.send_body(200, result)
                return
            if linux_control:
                if (not isinstance(body, dict) or not isinstance(body.get('action'), str)
                        or body['action'] not in CONTROLS):
                    raise ValueError('Choose an observation control')
                name, enabled = CONTROLS[body['action']]
                if enabled:
                    if set(body) != {'action'}:
                        raise ValueError('Unexpected pause parameters')
                elif (set(body) != {'action', 'pause_id'} or not isinstance(body['pause_id'], str)
                      or not body['pause_id']):
                    raise ValueError('Refresh before resuming.')
                self.server.policy.control(name, enabled, expected_epoch=body.get('pause_id'))
                self.send_body(200, {'control': name, 'enabled': enabled})
                return
            if control:
                if not isinstance(body, dict) or set(body) != {'action'} or body['action'] not in ('stop', 'resume'):
                    raise ValueError('Choose stop or resume')
                with self.server.control_lock:
                    state = self.server.defender_state
                    marker = state / 'stopped'
                    stopping = body['action'] == 'stop'
                    try:
                        if stopping:
                            marker.touch(exist_ok=True)
                        else:
                            # Windows refuses this open while the Go worker holds a nonshared handle.
                            with (state / 'worker.lock').open('ab'):
                                marker.unlink(missing_ok=True)
                    except OSError:
                        self.send_body(409, {'error': 'Could not set the stop marker.' if stopping else
                                             'Could not resume. Wait for active scans to exit and check state permissions.'})
                        return
                    with self.server.store.connect() as db:
                        self.server.policy._audit(db, 'defender_control', details=body)
                    self.send_body(200, {'emergency_stop': stopping})
                return
            if preview:
                from .updates import inventory_preview, inventory_definition_preview, verify_update, queue_review
                definitions = path == '/api/definition-preview'
                verify = path == '/api/update-verify'
                expected = {'request_id', 'fingerprint'} if verify else {'report_id'} if definitions else {'report_id', 'package'}
                flatpak = path in ('/api/flatpak-preview', '/api/flatpak-request')
                if flatpak:
                    expected = {'report_id', 'installation', 'ref'}
                    if path == '/api/flatpak-request':
                        expected.add('fingerprint')
                weekly = path == '/api/weekly-request'
                if weekly:
                    expected = {'sequence', 'package', 'fingerprint'}
                queue = path == '/api/update-request'
                if queue and isinstance(body, dict):
                    expected = {'report_id', 'fingerprint'}
                    if 'package' in body:
                        expected.add('package')
                if not isinstance(body, dict) or set(body) != expected or not all(
                        isinstance(v, str) and 0 < len(v) <= 256 for v in body.values()):
                    raise ValueError('Choose a reviewed update' if verify else 'Choose an inventory report to review')
                if not self.server.preview_lock.acquire(blocking=False):
                    self.send_body(409, {'error': 'Another preview is running.'})
                    return
                try:
                    if flatpak:
                        from .updates import flatpak_preview
                        policy = self.server.policy
                        guard = policy.scan_controls()
                        fingerprint = body.pop('fingerprint', None)
                        action = flatpak_preview(policy.store, **body)
                        if guard() or (fingerprint and fingerprint != action.fingerprint()):
                            raise ValueError('Flatpak review changed or interrupted. Preview again.')
                        result = (policy.request(action, review_guard=guard) if fingerprint else
                                  dict(policy.preview(action), report_id=body['report_id']))
                    elif weekly:
                        from .maintenance import queue_plan
                        result = queue_plan(self.server.policy, **body)
                    elif queue:
                        result = queue_review(self.server.policy, **body)
                    elif verify:
                        if self.server.policy.get(body['request_id'])['fingerprint'] != body['fingerprint']:
                            raise ValueError('Review changed. Refresh before checking versions.')
                        result = verify_update(self.server.policy, body['request_id'])
                    elif definitions:
                        result = inventory_definition_preview(self.server.policy, body['report_id'])
                    else:
                        result = inventory_preview(self.server.policy, body['report_id'], body['package'])
                finally:
                    self.server.preview_lock.release()
                self.send_body(200, result)
                return
            if diagnose:
                from .incidents import Incidents
                if path == '/api/incident-outcome':
                    if (not isinstance(body, dict) or set(body) != {'report_id','step','result'}
                            or not all(isinstance(v, str) and 0 < len(v) <= 128 for v in body.values())):
                        raise ValueError('Choose an incident, a step and an outcome')
                    history = Incidents(self.server.store).outcome(body['report_id'], body['step'], body['result'])
                    self.send_body(200, history)
                    return
                if path == '/api/recheck':
                    if (not isinstance(body, dict) or set(body) != {'report_id'}
                            or not isinstance(body['report_id'], str) or not 1 <= len(body['report_id']) <= 128):
                        raise ValueError('Choose an incident report')
                    if self.server.store.setting('emergency_stop', False):
                        self.send_body(409, {'error': 'Emergency stop is active.'})
                        return
                    if not self.server.recheck_lock.acquire(blocking=False):
                        self.send_body(409, {'error': 'A recheck is already running.'})
                        return
                    try:
                        report = Incidents(self.server.store).recheck(body['report_id'])
                    finally:
                        self.server.recheck_lock.release()
                    self.send_body(200, {'id': report['id']})
                    return
                if not isinstance(body, dict) or set(body) != {'application', 'dependency'} or body['application'] not in (
                        'Printing', 'File sharing', 'Other device'):
                    raise ValueError('Choose a supported discovery category')
                if not isinstance(body['dependency'], str) or not 1 <= len(body['dependency']) <= 80:
                    raise ValueError('Enter a short local device alias')
                if self.server.store.setting('emergency_stop', False):
                    self.send_body(409, {'error': 'Emergency stop is active.'})
                    return
                report = Incidents(self.server.store).record(body['application'], 'discovery', body['dependency'].strip())
                self.send_body(200, {'id': report['id']})
                return
            if not isinstance(body, dict) or set(body) - {'action', 'minutes'} or body.get('action') not in ('dismiss', 'snooze', 'details'):
                raise ValueError('Only alert acknowledgement controls are supported')
            result = self.server.alerts.choose(path.removeprefix('/api/alerts/'), body['action'], body.get('minutes', 15))
            self.send_body(200, result)
        except TimeoutError:
            self.send_body(408, {'error': 'Request timed out'})
        except (ValueError, UnicodeError) as exc:
            self.send_body(400, {'error': str(exc) if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError) else 'Invalid JSON request'})
