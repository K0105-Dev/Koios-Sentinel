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

    def request(self, path, auth=True, headers=None, method='GET'):
        combined = {'Authorization': 'Bearer test-session-token'} if auth else {}
        combined.update(headers or {})
        req = Request(self.server.origin + path, headers=combined, method=method)
        try:
            response = urlopen(req, timeout=3)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, response.read(), response.headers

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

    def test_offline_endpoints_and_no_mutation(self):
        for path in ('reports', 'reviews', 'audit', 'holds'):
            self.assertEqual(json.loads(self.request('/api/' + path)[1]), [])
        self.assertEqual(self.request('/api/reports/missing')[0], 404)
        self.assertEqual(self.request('/api/execute', method='POST')[0], 405)
        self.assertEqual(self.request('/api/missing')[0], 404)

    def test_static_assets_do_not_leak_token_or_files(self):
        code, body, _ = self.request('/', auth=False)
        self.assertEqual(code, 200)
        self.assertNotIn(b'test-session-token', body)
        self.assertEqual(self.request('/%2e%2e/state/sentinel.sqlite3')[0], 404)


if __name__ == '__main__':
    unittest.main()
