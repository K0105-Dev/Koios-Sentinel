"""Exercise real weekly ClamAV cancellation with a private Linux power sensor."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from koios_sentinel.jobs import Jobs, ac_power, resource_reason
from koios_sentinel.store import Store


def scanning(pid, root):
    """Look only below this test's Bubblewrap process."""
    process = Path('/proc') / str(pid)
    try:
        if (process / 'comm').read_text().strip() == 'clamscan':
            args = (process / 'cmdline').read_bytes().split(b'\0')
            return any(arg.startswith(b'--file-list=' + os.fsencode(root) + b'/koios-scan-') for arg in args)
        children = (process / 'task' / str(pid) / 'children').read_text().split()
        return any(scanning(child, root) for child in children)
    except (FileNotFoundError, ProcessLookupError):
        return False


def exercise(root):
    if ac_power() != 'ac' or resource_reason():
        raise RuntimeError('A powered, lightly loaded Linux system is required')
    supply = root / 'supplies' / 'AC'
    supply.mkdir(parents=True)
    (supply / 'type').write_text('Mains\n')
    sensor = supply / 'online'
    sensor.write_text('1\n')
    state = root / 'state'
    store = Store(state)
    jobs = Jobs(store)
    scope = root / 'scope'
    scope.mkdir()
    (scope / 'fixture.txt').write_text('weekly scan cancellation test\n')
    due = jobs.configure([scope])['jobs'][0]['next_due']
    cli = [sys.executable, '-m', 'koios_sentinel', '--state-dir', str(state), 'jobs', 'run']
    sandbox = ['bwrap', '--die-with-parent', '--unshare-net', '--ro-bind', '/', '/',
               '--dev', '/dev', '--proc', '/proc', '--bind', str(root), str(root),
               '--setenv', 'TMPDIR', str(root), '--ro-bind', str(supply.parent), '/sys/class/power_supply']
    with subprocess.Popen(sandbox + cli, stdout=subprocess.PIPE, text=True) as worker:
        try:
            deadline = time.monotonic() + 30
            while worker.poll() is None:
                if scanning(worker.pid, root):
                    break
                if time.monotonic() > deadline:
                    raise TimeoutError('ClamAV never reached the file scan')
                time.sleep(0.05)
            else:
                raise RuntimeError(worker.stdout.read())
            pending = supply / 'pending'
            pending.write_text('0\n')
            os.replace(pending, sensor)
            output, _ = worker.communicate(timeout=15)
        finally:
            if worker.poll() is None:
                worker.kill()
    assert worker.returncode == 3 and json.loads(output)['reason'] == 'battery', output
    report, = store.reports()
    assert report['deferred_reason'] == 'battery' and report['attempt'] == 1
    assert report['files_discovered'] == 1 and report['files_scanned'] == 0
    assert jobs.status()['jobs'][0]['next_due'] == due
    repeated = subprocess.run(sandbox + cli, capture_output=True, text=True, timeout=10)
    assert repeated.returncode == 3 and json.loads(repeated.stdout)['reason'] == 'battery'
    assert len(store.reports()) == 1
    print('Simulated battery cancelled the scan and preserved the original due date.', flush=True)

    # Remove the synthetic sensor entirely. The resumed worker uses real sysfs.
    result = subprocess.run(cli, capture_output=True, text=True, timeout=180, check=True)
    assert json.loads(result.stdout)['state'] == 'completed'
    last, deferred = store.reports()
    assert last['files_scanned'] == 1 and last['status'] == 'completed'
    assert last['job_run_id'] != deferred['job_run_id']
    assert jobs.status()['jobs'][0]['next_due'] > due
    assert jobs.run()['state'] == 'not_due'
    print('Physical AC check passed. One catch-up scan completed without a duplicate.')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Run with assertions enabled')
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix='.koios-weekly-') as tmp:
        exercise(Path(tmp))
