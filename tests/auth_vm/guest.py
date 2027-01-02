"""Guest-only polkit test. The test driver owns the PTY, outside Koios."""
import os
from pathlib import Path
import pty
import secrets
import select
import socket
import subprocess
import termios
import time

if os.geteuid() != 0 or os.getppid() != 1 or not Path('/koios-disposable-guest').is_file():
    raise SystemExit('Only for the disposable guest')


def client():
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    from koios_sentinel.auth_check import ACTION, DEFINITIONS, challenge
    read, write = os.pipe()
    with subprocess.Popen(['pkttyagent', '--process', str(os.getpid()), '--notify-fd', str(write)],
                          pass_fds=(write,)) as agent:
        os.close(write)
        try:
            assert select.select([read], [], [], 5)[0] and agent.poll() is None
            for index, action in enumerate((ACTION, ACTION, ACTION, DEFINITIONS)):
                state = challenge(lambda: 10, action_id=action)
                print('CHECK', action, state, flush=True)
                assert state == ('denied' if index == 0 else 'checked')
            state = challenge(lambda: 2, action_id=DEFINITIONS)
            print('CHECK timeout', state, flush=True)
            assert state == 'timed_out'
        finally:
            agent.terminate()


def run():
    listener = socket.socket(socket.AF_UNIX)
    listener.bind('/run/polkit/agent-helper.socket')
    os.chmod('/run/polkit/agent-helper.socket', 0o666)
    listener.listen()
    ready_fd, signal_fd = os.pipe()
    pid, terminal = pty.fork()
    if pid == 0:
        listener.close()
        os.close(signal_fd)
        assert os.read(ready_fd, 1) == b'1'
        os.close(ready_fd)
        client()
        os._exit(0)
    # Generate the guest-only password after forking the unprivileged client.
    password = secrets.token_hex(16).encode()
    digest = subprocess.check_output(['busybox', 'mkpasswd', '-m', 'sha512', '-P', '0'], input=password+b'\n').strip()
    os.umask(0o077)
    Path('/etc/shadow').write_bytes(b'root:'+digest+b':20000:0:99999:7:::\n')
    Path('/etc/shadow').chmod(0o600)
    os.close(ready_fd)
    os.write(signal_fd, b'1')
    os.close(signal_fd)
    prompts = 0
    deadline = time.monotonic() + 45
    pending = b''
    helpers = []
    while time.monotonic() < deadline:
        ready = select.select([terminal, listener], [], [], 1)[0]
        if listener in ready:
            connection, _ = listener.accept()
            with connection:
                helpers.append(subprocess.Popen(['/usr/lib/polkit-1/polkit-agent-helper-1', '--socket-activated'],
                                                stdin=connection, stdout=connection))
        if terminal in ready:
            try:
                data = os.read(terminal, 4096)
            except OSError:
                break
            if not data:
                break
            pending += data
            if b'Password:' in pending:
                prompts += 1
                pending = b''
                if prompts <= 4:
                    for _ in range(100):
                        if not termios.tcgetattr(terminal)[3] & termios.ECHO:
                            break
                        time.sleep(0.01)
                    assert not termios.tcgetattr(terminal)[3] & termios.ECHO
                    os.write(terminal, (b'wrong' if prompts == 1 else password) + b'\n')
    else:
        raise TimeoutError("Guest authentication did not finish")
    assert b'CHECK timeout timed_out' in pending
    assert os.waitpid(pid, 0)[1] == 0 and prompts == 5
    assert len(helpers) == 5 and helpers[0].wait(timeout=3) != 0
    assert all(h.wait(timeout=3) == 0 for h in helpers[1:4])
    assert helpers[-1].wait(timeout=5) != 0
    print('Five prompts verified: denial, APT twice, definitions, timeout')
    print('KOIOS_AUTH_OK')


run()
