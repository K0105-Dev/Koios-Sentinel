"""Exercise the installed Snap client against a private offline snapd socket."""
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
from socketserver import UnixStreamServer
import subprocess
import tempfile
import threading

from koios_sentinel.inventory import snap_offers


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        data = json.dumps({'type': 'sync', 'status-code': 200, 'status': 'OK',
                           'result': self.server.offers}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def run():
    with tempfile.TemporaryDirectory() as tmp:
        with UnixStreamServer(str(Path(tmp) / 'snapd.socket'), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                for offers in ([], [dict(name='fixture', version='2', revision='42',
                                         **{'download-size': 5000000})]):
                    server.requests = []
                    server.offers = offers
                    result = subprocess.run(['bwrap', '--unshare-net', '--ro-bind', '/', '/',
                        '--dev', '/dev', '--proc', '/proc', '--ro-bind', tmp, '/run',
                        '/usr/bin/snap', 'refresh', '--list'], stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, env=dict(PATH='/usr/bin:/bin', LC_ALL='C'),
                        text=True, timeout=12)
                    assert result.returncode == 0, result.stdout
                    assert server.requests == ['/v2/find?select=refresh'], server.requests
                    rows = snap_offers(result.stdout, [dict(name='fixture', revision='41')])
                    assert rows == ({'fixture': ('2', '42')} if offers else {})
                    print('Parsed', len(rows), 'offers')
            finally:
                server.shutdown()


if __name__ == '__main__':
    run()
