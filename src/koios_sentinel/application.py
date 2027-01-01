"""Observe a directly launched foreground program without capturing its I/O."""
from datetime import datetime, timedelta, timezone
import signal
import sqlite3
import subprocess
import sys
import time

from .incidents import Incidents


def repeated_timeout(store, alias, dependency, timed_out):
    key = (alias, dependency or '')
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        now = datetime.now(timezone.utc)
        db.execute('DELETE FROM application_timeouts WHERE observed < ? OR observed > ?',
                   ((now - timedelta(minutes=10)).isoformat(), now.isoformat()))
        previous = db.execute('DELETE FROM application_timeouts WHERE app=? AND dependency=?', key)
        repeated = previous.rowcount == 1
        if timed_out:
            db.execute('INSERT INTO application_timeouts VALUES (?, ?, ?)', (*key, now.isoformat()))
        return repeated


def watch(store, alias, argv, *, umask=-1, connection=(), timeouts=(), discovery=(), dependency=None,
          allow_refresh=False, permissions=()):
    if not argv or any(not label.strip() or not label.isprintable() or len(label) > 256
                       for label in (alias, dependency) if label is not None):
        raise ValueError('Supply a valid local label and a program to run')
    if allow_refresh and (not discovery or alias not in ('Printing', 'File sharing', 'Other device')):
        raise ValueError('Discovery refresh needs a discovery code and a supported application label')
    if discovery and not dependency:
        raise ValueError('Discovery codes require a dependency label')
    mappings = {}
    for kind, codes in [('permission_denied', permissions), ('discovery', discovery), ('connection', connection), ('timeout', timeouts)]:
        for code in codes:
            if not 1 <= code <= 255 or mappings.setdefault(code, kind) != kind:
                raise ValueError('Use distinct exit codes from 1 to 255 for each failure type')
    # The child shares the terminal and receives keyboard interrupts directly.
    # Never send a second interrupt, replay a command or terminate the app.
    started = time.time_ns() // 1000
    try:
        process = subprocess.Popen(argv, umask=umask)
    except PermissionError:
        print('Koios could not start the application. Permission denied.', file=sys.stderr)
        try:
            if not store.setting('emergency_stop', False):
                repeated_timeout(store, alias, dependency, False)
                Incidents(store).record(alias, 'permission_denied', launch_denied=True)
        except (OSError, ValueError, sqlite3.Error):
            print('Koios could not record application diagnostics.', file=sys.stderr)
        return 126
    with process as child:
        while True:
            try:
                status = child.wait()
                break
            except KeyboardInterrupt:
                continue
    finished = time.time_ns() // 1000
    result = status if status >= 0 else 128 - status
    try:
        if store.setting('emergency_stop', False):
            return result
        timed_out = status in timeouts
        repeated = repeated_timeout(store, alias, dependency, timed_out)
        if timed_out and not repeated:
            return result
        if status in (0, -signal.SIGINT, -signal.SIGTERM, -signal.SIGHUP, -signal.SIGPIPE):
            return result
        kind = mappings.get(status, 'unexpected_exit')
        peer = dependency if kind != 'unexpected_exit' else None
        Incidents(store).record(alias, kind, peer, exit_status=status, allow_refresh=allow_refresh,
                                process_window=(child.pid, started, finished))
    except (OSError, ValueError, sqlite3.Error):
        print('Koios could not record application diagnostics.', file=sys.stderr)
    return result
