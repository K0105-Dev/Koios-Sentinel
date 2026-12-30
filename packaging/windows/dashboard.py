"""Portable local viewer for this user's Windows observation queue."""
import os
from pathlib import Path
import sqlite3
from threading import Thread, Event
import webbrowser

from koios_sentinel.dashboard import DashboardServer
from koios_sentinel.defender import ingest
from koios_sentinel.store import Store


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

    with DashboardServer(store, port=0, defender_state=state) as server:
        thread = Thread(target=refresh, daemon=True)
        thread.start()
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
