"""Portable local viewer for this user's Windows observation queue."""
import json
import os
import subprocess
import sys
from urllib.parse import quote
from pathlib import Path
import sqlite3
from threading import Thread, Event
import webbrowser

from koios_sentinel.alerts import NotificationError
from koios_sentinel.dashboard import DashboardServer
from koios_sentinel.defender import ingest
from koios_sentinel.store import Store


class WindowsNotifier:
    timeout = 70

    def show(self, report, kind, alias):
        if report['event_type'] != 'defender':
            raise NotificationError('unsupported_report')
        heading = 'Urgent · Defender needs review'
        reason = ('A detection or a scan error is possible.' if report['exit_code'] == 2
                  else 'The scan failed after a retry.')
        age = report.get('signature_age_hours')
        freshness = 'Unknown' if age is None else f'{age:.1f} hours old'
        if age is not None and age > 48:
            freshness += ' (older than 48 hours)'
        evidence = (f"{alias} — {report['status']}\n{reason}\n"
                    f"Defender exit code {report['exit_code']} · Definitions at scan start — {freshness}\n"
                    f"Report {report['id']}")
        try:
            result = subprocess.run(
                [sys.executable, '-I', '-S', str(Path(__file__).with_name('popup.py'))],
                input=json.dumps([heading, evidence]).encode(), capture_output=True,
                timeout=self.timeout, check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            raise NotificationError('popup_unavailable') from exc
        action = result.stdout.strip()
        if action not in (b'details', b'snooze', b'dismiss', b'delivered'):
            raise NotificationError('invalid_popup_response')
        return action.decode('ascii')


def deliver(server):
    def details(identifier):
        try:
            return webbrowser.open(server.launch_url + '&report=' + quote(identifier, safe=''))
        except (OSError, webbrowser.Error):
            return False
    return server.alerts.deliver_one(WindowsNotifier(), details)


def main():
    state = Path(os.environ['LOCALAPPDATA']) / 'Koios Sentinel' / 'state'
    store = Store(state)
    done = Event()

    def refresh():
        while not done.is_set():
            try:
                summary = ingest(store, state / 'reports')
                if summary['rejected']:
                    print('Unverified Defender reports:', summary['rejected'], flush=True)
            except (OSError, sqlite3.Error):
                print('Could not refresh local reports. Retrying in 30 seconds.', flush=True)
            done.wait(30)

    def notify():
        while not done.is_set():
            try:
                result = deliver(server)
                if result and result['state'] == 'failed':
                    print('Desktop alert unavailable. Check the dashboard.', flush=True)
            except (OSError, sqlite3.Error):
                print('Could not access the alert queue.', flush=True)
            done.wait(2)

    with DashboardServer(store, port=0, defender_state=state) as server:
        thread = Thread(target=refresh, daemon=True)
        thread.start()
        Thread(target=notify, daemon=True).start()
        print('Private dashboard link:', server.launch_url, flush=True)
        print('Press Ctrl+C to close the dashboard.', flush=True)
        Thread(target=webbrowser.open, args=(server.launch_url,), daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            done.set()
            thread.join(timeout=5)


if __name__ == '__main__':
    main()
