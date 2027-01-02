"""Local desktop session: authenticated dashboard plus interactive notifications."""
from threading import Thread
import time
from urllib.parse import quote
import webbrowser

from .tray import tray
from .launcher import listener
from .alerts import Alerts
from .dashboard import DashboardServer


def run_desktop(store, port=8765, with_tray=False):
    alerts = Alerts(store)
    with DashboardServer(store, port) as server, tray(server, with_tray), listener(server):
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        print('Local dashboard: ' + server.launch_url, flush=True)
        print('Desktop alerts active. Press Ctrl+C to stop this session.', flush=True)
        def open_details(report_id):
            try:
                return webbrowser.open(server.launch_url + '&report=' + quote(report_id, safe=''))
            except (OSError, webbrowser.Error):
                return False
        try:
            while True:
                result = alerts.deliver_one(open_details=open_details)
                if result is None or result.get('state') == 'failed':
                    time.sleep(2)
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            thread.join(timeout=5)
