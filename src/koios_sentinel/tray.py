"""Keep GTK in a separate process so popup delivery never blocks tray controls."""
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
from threading import Thread
import webbrowser

CONTROLS = {'stop': ('emergency_stop', True), 'resume': ('emergency_stop', False),
            'maintenance_on': ('maintenance_mode', True), 'maintenance_off': ('maintenance_mode', False)}


def dispatch(server, action):
    if action == 'status':
        return {'stopped': server.store.setting('emergency_stop', False),
                'maintenance': server.store.setting('maintenance_mode', False),
                'alerts': len(server.alerts.items())}
    if action == 'open':
        if not webbrowser.open(server.launch_url):
            print('Dashboard browser unavailable', file=sys.stderr, flush=True)
    elif action in CONTROLS:
        server.policy.control(*CONTROLS[action])
    elif action == 'embedded':
        print('Koios tray icon embedded', file=sys.stderr, flush=True)


def serve(server, helper):
    try:
        for line in helper.stdout:
            response = dispatch(server, line.strip())
            if response is not None:
                helper.stdin.write(json.dumps(response) + '\n')
                helper.stdin.flush()
    except (OSError, webbrowser.Error):
        print('Tray connection or browser unavailable', file=sys.stderr, flush=True)
    finally:
        helper.stdin.close()


@contextmanager
def tray(server, enabled):
    if not enabled:
        yield
        return
    try:
        helper = subprocess.Popen(['/usr/bin/python3', '-I', str(Path(__file__).with_name('tray_ui.py'))],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    except OSError:
        print('Tray helper unavailable', file=sys.stderr, flush=True)
        yield
        return
    worker = Thread(target=serve, args=(server, helper), daemon=True)
    worker.start()
    try:
        yield
    finally:
        if helper.poll() is None:
            helper.terminate()
        try:
            helper.wait(timeout=3)
        except subprocess.TimeoutExpired:
            helper.kill()
            helper.wait()
        worker.join(timeout=3)
        helper.stdout.close()
