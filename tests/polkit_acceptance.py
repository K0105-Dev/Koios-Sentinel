"""Load the packaged policy in a disposable polkitd without a desktop or agent."""
import os
from pathlib import Path
import subprocess
import sys
import time

import koios_sentinel
from koios_sentinel.auth_check import ACTION, DEFINITIONS, challenge


def sandbox():
    source = Path(__file__).resolve()
    package = Path(koios_sentinel.__file__).resolve().parent
    policy = source.parents[1] / 'packaging/linux/org.koios.sentinel.policy'
    return subprocess.run([
        '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--uid', '1000', '--gid', '1000',
        '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
        '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc',
        '--tmpfs', '/etc', '--tmpfs', '/tmp', '--tmpfs', '/run', '--tmpfs', '/var',
        '--tmpfs', '/usr/share/polkit-1/actions', '--tmpfs', '/usr/share/polkit-1/rules.d',
        '--ro-bind', str(policy), '/usr/share/polkit-1/actions/' + policy.name,
        '--ro-bind', str(package), '/fixture/koios_sentinel', '--ro-bind', str(source), '/fixture/test.py',
        '--clearenv', '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'HOME', '/tmp',
        '--setenv', 'DBUS_SYSTEM_BUS_ADDRESS', 'unix:path=/run/bus', '--chdir', '/tmp',
        '/usr/bin/python3', '/fixture/test.py', os.readlink('/proc/self/ns/mnt')], timeout=20).returncode


def exercise():
    if Path(__file__) != Path('/fixture/test.py') or os.readlink('/proc/self/ns/mnt') == sys.argv[1]:
        raise RuntimeError('Expected isolated mounts')
    Path('/etc/passwd').write_text('polkitd:x:1000:1000:polkit:/tmp:/bin/false\n')
    Path('/etc/group').write_text('polkitd:x:1000:\n')
    Path('/etc/machine-id').write_text('1'*32 + '\n')
    for path in ('/etc/polkit-1/rules.d','/run/polkit-1/rules.d','/var/lib/polkit-1'):
        Path(path).mkdir(parents=True)
    subprocess.run(['dbus-daemon', '--session', '--fork', '--address=unix:path=/run/bus'], check=True)
    daemon = subprocess.Popen(['/usr/lib/polkit-1/polkitd', '--no-debug'])
    def run(argv, timeout):
        assert '--allow-user-interaction' not in argv
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    deadline = time.monotonic() + 5
    while run(['pkaction', '--action-id', ACTION], 2).returncode:
        if daemon.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError('Private policy service failed to start')
        time.sleep(0.05)
    for action in (ACTION, DEFINITIONS):
        assert challenge(lambda: 5, run, action_id=action) == 'denied'
    start = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19]
    helper = Path(koios_sentinel.__file__).with_name('polkit_prompt.py')
    for action in (ACTION, DEFINITIONS):
        with subprocess.Popen(['/usr/bin/python3', '-I', str(helper), f'{os.getpid()},{start},{os.getuid()}', '4', action],
                              stdin=subprocess.PIPE) as child:
            assert child.wait(timeout=7) == 1
    print('Private polkitd loaded Koios policy and denied both non-session checks.')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        sys.exit(sandbox())
    exercise()
