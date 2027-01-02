"""Check the installed viewer without opening a browser or importing owner reports."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from threading import Thread


def verify():
    root = Path(os.environ['LOCALAPPDATA']) / 'Koios Sentinel'
    viewer = root / 'bin/viewer'
    sys.path.insert(0, str(viewer))
    from dashboard import DashboardServer, Store

    with TemporaryDirectory() as directory, DashboardServer(
            Store(Path(directory)), port=0, defender_state=root / 'state') as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def fetch(path, status=200, authenticated=False):
            connection = HTTPConnection('127.0.0.1', server.server_port, timeout=20)
            try:
                headers = {'Authorization': 'Bearer ' + server.token} if authenticated else {}
                connection.request('GET', path, headers=headers)
                response = connection.getresponse()
                if response.status != status:
                    raise ValueError('Unexpected dashboard response')
                return response.read()
            finally:
                connection.close()

        try:
            fetch('/api/status', 401)
            page = fetch('/').decode()
            assets = re.findall(r'(?:src|href)="(/assets/[A-Za-z0-9._-]+)"', page)
            if not {'.js', '.css'} <= {Path(asset).suffix for asset in assets}:
                raise ValueError('Dashboard assets missing')
            for asset in assets:
                if fetch(asset) != (viewer / 'koios_sentinel/web' / asset[1:]).read_bytes():
                    raise ValueError('Unexpected dashboard asset')
            status = json.loads(fetch('/api/status', authenticated=True))
            if status.get('defender_controls') is not True:
                raise ValueError('Defender controls unavailable')
            if os.name == 'nt':
                controls = status.get('scan_control') or {}
                if controls.get('platform') != 'windows' or controls.get('frequency') != sys.argv[1]:
                    raise ValueError('Dashboard cannot confirm the installed schedule')
        finally:
            server.shutdown()
            thread.join(timeout=5)


if __name__ == '__main__':
    verify()
