"""Observe a directly launched foreground program without capturing its I/O."""
import signal
import sqlite3
import subprocess
import sys

from .incidents import Incidents


def watch(store, alias, argv, *, umask=-1):
    if not alias.strip() or not alias.isprintable() or len(alias) > 256 or not argv:
        raise ValueError('Supply a local application label and a program to run')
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
    if status in (0, -signal.SIGINT, -signal.SIGTERM, -signal.SIGHUP, -signal.SIGPIPE):
        return result
    try:
        if not store.setting('emergency_stop', False):
            Incidents(store).record(alias, 'unexpected_exit', exit_status=status)
    except (OSError, ValueError, sqlite3.Error):
        print('Koios could not record application diagnostics.', file=sys.stderr)
    return result
