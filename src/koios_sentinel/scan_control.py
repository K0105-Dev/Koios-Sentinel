"""Control only the installed user's fixed observation task."""
import os
import re
from pathlib import Path
import subprocess
import tempfile

CALENDAR = {'daily': 'daily', 'twice_daily': '*-*-* 00,12:00:00', 'weekly': 'weekly'}
TIMER = 'koios-sentinel.timer'
SERVICE = 'koios-sentinel.service'
MANUAL = 'koios-sentinel-manual.service'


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


def timer_state(output, expected):
    """Confirm the active manager's effective calendar, including extra triggers."""
    fields = {}
    for line in output.splitlines():
        key, sep, value = line.partition('=')
        if not sep or key in fields:
            return 'custom'
        fields[key] = value
    if fields.get('Unit') != SERVICE or fields.get('NeedDaemonReload') != 'no':
        return 'unverified'
    if fields.get('ActiveState') != 'active':
        return 'inactive'
    if fields.get('UnitFileState') != 'enabled':
        return 'not_enabled'
    calendar = re.fullmatch(r'\{ OnCalendar=(.+?) ; next_elapse=[^{}]* \}', fields.get('TimersCalendar', ''))
    expressions = {'daily': '*-*-* 00:00:00', 'weekly': 'Mon *-*-* 00:00:00',
                   'twice_daily': CALENDAR['twice_daily']}
    if (not calendar or calendar[1] != expressions.get(expected) or fields.get('TimersMonotonic')
            or fields.get('OnClockChange') == 'yes' or fields.get('OnTimezoneChange') == 'yes'
            or fields.get('Persistent') != 'yes'):
        return 'custom'
    return 'active'


def linux(action, home, run):
    units = home / '.config/systemd/user'
    if not all((units / name).is_file() for name in (TIMER, SERVICE)):
        return None
    path = units / (TIMER + '.d') / '80-koios-frequency.conf'
    if path.is_symlink():
        raise ValueError('Unexpected schedule link')
    previous = path.read_text() if path.exists() else None
    frequency = 'daily' if previous is None else next((k for k in CALENDAR if config(k) == previous), None)

    def ctl(*args):
        return run(['/usr/bin/systemctl', '--user', *args], check=True, capture_output=True,
                   text=True, timeout=10, env=dict(os.environ, LC_ALL='C'))

    def inspect(expected):
        fields = ('Unit,TimersCalendar,TimersMonotonic,ActiveState,UnitFileState,NeedDaemonReload,'
                  'Persistent,OnClockChange,OnTimezoneChange')
        return timer_state(ctl('show', '--property=' + fields, TIMER).stdout, expected)

    state = inspect(frequency)
    manual = (units / MANUAL).is_file()
    running = manual and ctl('show', '--property=ActiveState', '--value', MANUAL).stdout.strip() in (
        'activating', 'active', 'deactivating')
    if action == 'start':
        if not manual or running:
            raise ValueError('Manual scan service is missing or busy')
        ctl('start', '--no-block', MANUAL)
    elif action in CALENDAR:
        if state != 'active':
            raise ValueError('Existing timer is inactive or independently configured')
        write(path, config(action))
        try:
            ctl('daemon-reload')
            ctl('restart', TIMER)
            if inspect(action) != 'active':
                raise ValueError('Effective schedule does not match the requested calendar')
        except (ValueError, OSError, subprocess.SubprocessError):
            write(path, previous)
            ctl('daemon-reload')
            ctl('restart', TIMER)
            raise
        frequency = action
    return dict(manual_available=manual, manual_running=running,
                frequency=frequency if state == 'active' else None, timer_state=state,
                options=list(CALENDAR) if state == 'active' else [], platform='linux')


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
