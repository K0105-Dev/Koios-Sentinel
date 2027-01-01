"""Linux CLI check with a silent loopback listener and a bound, non-listening socket."""
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from koios_sentinel.alerts import Alerts
from koios_sentinel.store import Store


def run(root, label, peer, expected):
    port = peer.getsockname()[1]
    args = [sys.executable, '-m', 'koios_sentinel', '--state-dir', str(root), 'watch-app',
            '--connection-code', '7', '--timeout-code', '28', '--dependency', 'Local fixture',
            label, '--', '/usr/bin/curl', '-q', '--silent', '--noproxy', '*', '--max-time',
            '0.4', f'http://127.0.0.1:{port}/']
    result = subprocess.run(args, timeout=15, capture_output=True)
    assert result.returncode == expected, (result.returncode, result.stderr)


with tempfile.TemporaryDirectory() as tmp, socket.socket() as silent, socket.socket() as refused:
    root = Path(tmp)
    store = Store(root)
    silent.bind(('127.0.0.1', 0))
    silent.listen(4)
    refused.bind(('127.0.0.1', 0))
    run(root, 'Printer', silent, 28)
    assert not store.reports()
    run(root, 'Printer', silent, 28)
    run(root, 'Files', refused, 7)
    connection, timeout = store.reports()
    assert timeout['symptom'] == 'timeout' and connection['symptom'] == 'connection'
    assert connection['incident_id'] == timeout['incident_id']
    assert connection['affected_apps'] == ['Files', 'Printer']
    assert len(Alerts(store).items()) == 1
    print('Two loopback timeouts and one refused connection produced two reports and one alert.')
