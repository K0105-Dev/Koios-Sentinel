"""Ask the user's running desktop session to open its own private URL."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import socketserver
import subprocess
from threading import Thread
import time
import webbrowser


def address():
    return str(Path(os.environ['XDG_RUNTIME_DIR']) / 'koios-dashboard.sock')


@contextmanager
def listener(server):
    if not os.environ.get('XDG_RUNTIME_DIR') or not os.environ.get('INVOCATION_ID'):
        yield
        return

    class Open(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            if self.request.recv(8) == b'open':
                self.request.sendall(b'ok' if webbrowser.open(server.launch_url) else b'error')

    path = Path(address())
    if path.is_socket():
        path.unlink()
    with socketserver.UnixStreamServer(str(path), Open) as channel:
        path.chmod(0o600)
        thread = Thread(target=channel.serve_forever, daemon=True)
        thread.start()
        try:
            yield
        finally:
            channel.shutdown()
            thread.join()
            path.unlink(missing_ok=True)


def launch():
    try:
        subprocess.run(['/usr/bin/systemctl', '--user', 'start', 'koios-sentinel-desktop.service'],
                       check=True, timeout=30)
        for _ in range(80):
            with socket.socket(socket.AF_UNIX) as channel:
                channel.settimeout(10)
                try:
                    channel.connect(address())
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(0.1)
                    continue
                channel.sendall(b'open')
                if channel.recv(8) == b'ok':
                    return 0
                break
    except (KeyError, OSError, subprocess.SubprocessError):
        pass
    message = 'Could not open the dashboard. Check your browser and the Koios desktop service.'
    print(message)
    try:
        subprocess.run(['/usr/bin/notify-send', 'Koios Sentinel', message], timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass
    return 1
