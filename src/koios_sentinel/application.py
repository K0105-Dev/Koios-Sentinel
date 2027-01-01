"""Observe a directly launched foreground program without capturing its I/O."""
from datetime import datetime, timedelta, timezone
import signal
import sqlite3
import subprocess
import sys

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


def watch(store, alias, argv, *, umask=-1, connection=(), timeouts=(), dependency=None):
    if not argv or any(not label.strip() or not label.isprintable() or len(label) > 256
                       for label in (alias, dependency) if label is not None):
        raise ValueError('Supply a valid local label and a program to run')
    if set(connection).intersection(timeouts) or any(
            not 1 <= code <= 255 for code in (*connection, *timeouts)):
        raise ValueError('Use distinct connection and timeout codes from 1 to 255')
    # The child shares the terminal and receives keyboard interrupts directly.
    # Never send a second interrupt, replay a command or terminate the app.
    with subprocess.Popen(argv, umask=umask) as child:
        while True:
            try:
                status = child.wait()
                break
            except KeyboardInterrupt:
                continue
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
        kind = 'timeout' if timed_out else 'connection' if status in connection else 'unexpected_exit'
        peer = dependency if kind != 'unexpected_exit' else None
        Incidents(store).record(alias, kind, peer, exit_status=status)
    except (OSError, ValueError, sqlite3.Error):
        print('Koios could not record application diagnostics.', file=sys.stderr)
    return result
