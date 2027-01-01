"""One-shot polkit readiness exercise. No privilege or authorization is granted by Koios."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time

from .policy import Action
from .scanner import utcnow
from .updates import apt_preview, definition_preview

ACTION = 'org.koios.sentinel.check-apt'
DEFINITIONS = 'org.koios.sentinel.check-definitions'


def invoke(argv, timeout):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}, timeout=timeout, text=True)


def interactive(identity, timeout, active, action_id=ACTION):
    helper = Path(__file__).with_name('polkit_prompt.py')
    deadline = time.monotonic() + timeout
    with subprocess.Popen(['/usr/bin/python3', '-I', str(helper), identity, str(timeout), action_id],
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env={'LC_ALL':'C', 'PATH':'/usr/bin:/bin'}) as child:
        try:
            while child.poll() is None:
                if not active():
                    return 'cancelled'
                if time.monotonic() >= deadline:
                    return 'timed_out'
                try:
                    child.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    pass
            if time.monotonic() >= deadline:
                return 'timed_out'
            return child.returncode
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()


def challenge(remaining, run=invoke, *, active=lambda: True, prompt=interactive, action_id=ACTION):
    """Refuse implicit grants before and after the interactive check."""
    if action_id not in (ACTION, DEFINITIONS):
        return 'policy_mismatch'
    try:
        info = run(['/usr/bin/pkaction', '--verbose', '--action-id', action_id], 5)
        if info.returncode:
            return 'policy_unavailable'
        defaults = re.findall(r'^\s*implicit (any|inactive|active):[ \t]+(\S+)$', info.stdout, re.M)
        if len(defaults) != 3 or dict(defaults) != {'any':'no', 'inactive':'no', 'active':'auth_admin'}:
            return 'policy_mismatch'
        # Field 22 follows the parenthesized comm, which may itself contain spaces or ')'.
        start = int(Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19])
        argv = ['/usr/bin/pkcheck', '--action-id', action_id, '--process', f'{os.getpid()},{start},{os.getuid()}']
        before = run(argv, 5).returncode
        if before != 2:
            return {0:'already_authorized', 1:'denied'}.get(before, 'unavailable')
        timeout = min(60, remaining())
        if timeout <= 0:
            return 'expired'
        if not active():
            return 'cancelled'
        code = prompt(argv[-1], timeout, active, action_id)
        if isinstance(code, str):
            return code
        if code:
            return {1:'denied', 2:'agent_unavailable', 3:'dismissed'}.get(code, 'unavailable')
        return 'checked' if run(argv, 5).returncode == 2 else 'freshness_unverified'
    except subprocess.TimeoutExpired:
        return 'timed_out'
    except (OSError, UnicodeError, ValueError, IndexError):
        return 'unavailable'


def check(policy, request_id, fingerprint, confirm, authenticate=challenge, simulate=apt_preview):
    controls = policy.scan_controls()
    request = policy.get(request_id)
    action = Action(**request['action'])
    adapter = action.parameters.get('adapter')
    if (action.operation, adapter) == ('install_update', 'apt_simulation'):
        action_id = ACTION
        def preview():
            return simulate(action.target)
    elif (action.operation, adapter) == ('refresh_definitions', 'clamav_definition_review'):
        action_id = DEFINITIONS
        preview = definition_preview
    else:
        raise ValueError('Choose an APT simulation or ClamAV definition review.')
    if (request['state'] != 'approved' or request['expired'] or request['level'] != 'administrative'
            or request['fingerprint'] != fingerprint or action.fingerprint() != fingerprint
            or action.parameters.get('simulation_only') is not True or controls()):
        raise ValueError('Choose a current approved update review with matching fingerprint and no pauses.')
    def remaining():
        return (datetime.fromisoformat(request['expires_at']) - datetime.now(timezone.utc)).total_seconds()

    def valid(db):
        row = db.execute('SELECT state,action,fingerprint,expires_at FROM action_requests WHERE id=?',
                         (request_id,)).fetchone()
        return (row == ('approved', action.canonical(), fingerprint, request['expires_at'])
                and request['expires_at'] > utcnow() and not controls())

    with policy.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not valid(db) or db.execute("SELECT 1 FROM audit WHERE event='auth_check_started' AND request_id=?",
                                       (request_id,)).fetchone():
            raise ValueError('Check already attempted or no longer eligible. Create a new review.')
        policy._audit(db, 'auth_check_started', request_id, dict(fingerprint=fingerprint, policy=action_id))
    def active():
        with policy.store.connect() as db:
            return valid(db)

    outcome = 'cancelled'
    try:
        if preview().fingerprint() != fingerprint:
            outcome = 'changed'
        elif not controls() and remaining() > 0 and confirm(request['action'], remaining(), active):
            with policy.store.connect() as db:
                eligible = valid(db)
            if eligible and preview().fingerprint() != fingerprint:
                outcome = 'changed'
            elif eligible and active():
                outcome = authenticate(remaining, active=active, action_id=action_id)
                if outcome == 'checked' and preview().fingerprint() != fingerprint:
                    outcome = 'changed'
    except (ValueError, OSError):
        outcome = 'unverified'
    except (KeyboardInterrupt, EOFError):
        outcome = 'cancelled'
    with policy.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not valid(db):
            outcome = 'expired' if remaining() <= 0 else 'cancelled'
        result = dict(state=outcome, executable=False, request_id=request_id, fingerprint=fingerprint)
        policy._audit(db, 'auth_check_finished', request_id, result)
    return result


def confirm_terminal(action, seconds, active):
    with open('/dev/tty', 'w') as output, open('/dev/tty', 'r') as input_stream:
        print('Koios Sentinel administrator authentication test. No packages or definitions will be installed.', file=output)
        print(json.dumps(action, indent=2, ensure_ascii=True), file=output)
        print('Type Continue to test authentication or press Enter to deny. ', end='', flush=True, file=output)
        deadline = time.monotonic() + min(60, seconds)
        while time.monotonic() < deadline and active():
            if select.select([input_stream], [], [], 0.25)[0]:
                return input_stream.readline().strip() == 'Continue'
        return False
