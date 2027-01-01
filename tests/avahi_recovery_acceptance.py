"""Exercise real Avahi in a disposable network with its own D-Bus and state."""
from pathlib import Path
import os
import subprocess
import sys
import time

import koios_sentinel


def sandbox():
    package = Path(koios_sentinel.__file__).resolve().parent
    args = ['bwrap', '--unshare-all', '--die-with-parent', '--uid', '0', '--gid', '0',
            '--cap-add', 'CAP_NET_ADMIN', '--ro-bind', '/usr', '/usr', '--tmpfs', '/etc',
            '--tmpfs', '/etc/avahi', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
            '--symlink', 'usr/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/run',
            '--tmpfs', '/tmp', '--ro-bind', str(package), '/fixture/koios_sentinel',
            '--ro-bind', str(Path(__file__).resolve()), '/fixture/test.py', '--chdir', '/fixture',
            '--clearenv', '--setenv', 'PATH', '/usr/bin:/usr/sbin', '--setenv', 'HOME', '/tmp',
            '--setenv', 'DBUS_SYSTEM_BUS_ADDRESS', 'unix:path=/run/bus',
            '/usr/bin/python3', '/fixture/test.py', os.readlink('/proc/self/ns/net')]
    return subprocess.run(args, timeout=40).returncode


def exercise():
    from unittest.mock import patch
    from koios_sentinel import discovery
    from koios_sentinel.alerts import Alerts
    from koios_sentinel.incidents import Incidents
    from koios_sentinel.store import Store
    from koios_sentinel.system_snapshot import command

    if os.readlink('/proc/self/ns/net') == sys.argv[1] or Path(__file__) != Path('/fixture/test.py'):
        raise RuntimeError('Isolated fixture required')
    for args in ('link add dummy0 type dummy', 'addr add 192.0.2.5/24 dev dummy0', 'link set dummy0 multicast on up'):
        subprocess.run(['ip', *args.split()], check=True)
    Path('/etc/passwd').write_text('root:x:0:0:root:/tmp:/bin/sh\navahi:x:0:0:avahi:/tmp:/bin/false\n')
    Path('/etc/group').write_text('root:x:0:\navahi:x:0:\n')
    Path('/etc/machine-id').write_text('1' * 32 + '\n')
    Path('/run/avahi-daemon').mkdir()
    Path('/etc/resolv.conf').touch()
    Path('/etc/avahi/services').mkdir()
    Path('/etc/avahi/hosts').touch()
    Path('/tmp/avahi.conf').write_text('[server]\nhost-name=desk\nuse-ipv6=no\nallow-interfaces=dummy0\n')
    subprocess.run(['dbus-daemon', '--session', '--fork', '--address=unix:path=/run/bus'], check=True)
    denied = Store(Path('/tmp/denied'))
    with patch.object(discovery, 'command', side_effect=AssertionError('Unapproved network query')):
        Incidents(denied).record('Printing', 'discovery', 'desk.local', exit_status=1, allow_refresh=True)
    with denied.connect() as db:
        assert db.execute('SELECT count(*) FROM discovery_runs').fetchone()[0] == 0

    store = Store(Path('/tmp/state'))
    incidents = Incidents(store)
    with patch('koios_sentinel.discovery.pilot', return_value={'observed_days': 7}):
        discovery.configure(store, 'desk.local')
    outcomes = []

    def invoke(argv, timeout):
        result = command(argv, timeout)
        outcomes.append(result['ok'])
        if result['ok']:
            assert result['text'].split() == ['desk.local', '192.0.2.5']
        if len(outcomes) == 1:
            # Simulate a service returning between attempts, outside Koios.
            log = Path('/tmp/avahi.log')
            with log.open('w') as stream:
                daemon = subprocess.Popen(['avahi-daemon', '--no-drop-root', '--no-chroot', '--no-rlimits',
                                           '-f', '/tmp/avahi.conf'], stderr=stream, env=dict(os.environ, LC_ALL='C'))
            deadline = time.monotonic() + 8
            while 'Server startup complete' not in log.read_text():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(log.read_text())
                time.sleep(0.05)
        return result

    with patch.object(discovery, 'command', invoke):
        first = incidents.record('Printing', 'discovery', 'desk.local', exit_status=1, allow_refresh=True)
        second = incidents.record('File sharing', 'discovery', 'desk.local', exit_status=1, allow_refresh=True)
        incidents.recheck(first['id'])
    assert first['incident_id'] == second['incident_id']
    assert len(Alerts(store).items()) == 1
    with store.connect() as db:
        rows = db.execute('SELECT state, attempts FROM discovery_runs').fetchall()
    assert outcomes == [False, True] and rows == [('resolved', 2)], (outcomes, rows)
    assert not any(b'192.0.2.5' in path.read_bytes() for path in store.directory.glob('sentinel.sqlite3*'))
    print('Native Avahi recovered on attempt two. One alert, no repeated lookup.')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        sys.exit(sandbox())
    exercise()
