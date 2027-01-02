"""Control only the installed user's fixed observation task."""
import os
from pathlib import Path
import subprocess
import tempfile

CALENDAR = {'daily': 'daily', 'twice_daily': '*-*-* 00,12:00:00', 'weekly': 'weekly'}
TIMER = 'koios-sentinel.timer'
SERVICE = 'koios-sentinel.service'


def config(choice):
    return '[Timer]\nOnCalendar=\nOnCalendar=' + CALENDAR[choice] + '\n'


def write(path, text):
    if text is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(text.encode())
    os.replace(tmp.name, path)


def linux(action, home, run):
    units = home / '.config/systemd/user'
    if not all((units / name).is_file() for name in (TIMER, SERVICE)):
        return None
    path = units / (TIMER + '.d') / '80-koios-frequency.conf'
    if path.is_symlink():
        raise ValueError('Unexpected schedule link')
    previous = path.read_text() if path.exists() else None
    frequency = 'daily' if previous is None else next((k for k in CALENDAR if config(k) == previous), None)
    if frequency is None:
        raise ValueError('Custom schedule file detected')

    def ctl(*args):
        run(['/usr/bin/systemctl', '--user', *args], check=True, capture_output=True, timeout=10)

    if action == 'start':
        ctl('start', '--no-block', SERVICE)
    elif action in CALENDAR:
        write(path, config(action))
        try:
            ctl('daemon-reload')
            ctl('restart', TIMER)
        except (OSError, subprocess.SubprocessError):
            write(path, previous)
            ctl('daemon-reload')
            ctl('restart', TIMER)
            raise
        frequency = action
    return dict(frequency=frequency, options=list(CALENDAR), platform='linux')


def manage(server, action='status'):
    if action not in ('status', 'start', *CALENDAR):
        raise ValueError('Choose a supported scan control')
    try:
        if server.defender_state is not None:
            if os.name != 'nt' or action == 'twice_daily':
                return None
            script = server.defender_state.parent / 'bin/viewer/scan.ps1'
            if not script.is_file():
                return None
            shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
            result = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-File', script, action],
                                    capture_output=True, text=True, timeout=15, check=True)
            frequency = result.stdout.strip()
            if frequency in ('daily', 'weekly'):
                return dict(frequency=frequency, options=['daily', 'weekly'], platform='windows')
            return None
        home = Path.home()
        if server.store.directory != home / '.local/state/koios-sentinel':
            return None
        return linux(action, home, subprocess.run)
    except (OSError, ValueError, subprocess.SubprocessError):
        if action == 'status':
            return None
        raise ValueError('Scan control failed. Check the installed task and its schedule.') from None
