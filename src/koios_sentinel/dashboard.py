"""Loopback-only dashboard with per-process bearer authentication."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import secrets
from urllib.parse import unquote, urlsplit

from .policy import Policy
from .store import redacted


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, store, port=8765, token=None, web_root=None):
        self.store = store
        self.policy = Policy(store)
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
                self.send_body(200, {'mode': 'observation',
                    'emergency_stop': store.setting('emergency_stop', False),
                    'maintenance_mode': store.setting('maintenance_mode', False),
                    'cloud_review_enabled': False})
            elif path == '/api/reports':
                self.send_body(200, [redacted(r) for r in store.reports(100)])
            elif path.startswith('/api/reports/'):
                report = store.get(path.removeprefix('/api/reports/'))
                self.send_body(200 if report else 404, report or {'error': 'Report not found'})
            elif path == '/api/reviews':
                with store.connect() as db:
                    rows = db.execute('''SELECT report_id, state, result FROM reviews
                        JOIN reports ON reports.id = reviews.report_id
                        ORDER BY reports.started_at DESC LIMIT 100''').fetchall()
                self.send_body(200, [{'report_id': r[0], 'state': r[1],
                                     'result': json.loads(r[2]) if r[2] else None} for r in rows])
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
        # There is intentionally no live action/approval endpoint in this milestone.
        self.send_body(405, {'error': 'This dashboard is read-only'})
