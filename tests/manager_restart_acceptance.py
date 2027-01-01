"""Miss a real timer deadline across isolated systemd user manager lifetimes."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid


REPO = Path(__file__).resolve().parents[1]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def wait_for(process, predicate, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        require(process.poll() is None, 'Isolated manager exited early')
        if predicate():
            return
        time.sleep(.1)
    raise RuntimeError('Timed out waiting for ' + predicate.__name__)


@contextmanager
def manager(root, group, number):
    runtime = root / f'runtime{number}'
    runtime.mkdir(mode=0o700)
    # Only the newly delegated scope and disposable work tree are writable.
    args = ['bwrap', '--unshare-pid', '--unshare-net', '--unshare-ipc', '--unshare-uts',
            '--die-with-parent', '--ro-bind', '/usr', '/usr',
            '--symlink','usr/bin','/bin','--symlink','usr/lib','/lib','--symlink','usr/lib64','/lib64',
            '--ro-bind','/etc/passwd','/etc/passwd','--ro-bind','/etc/group','/etc/group',
            '--ro-bind','/etc/machine-id','/etc/machine-id','--dir','/run/systemd/system',
            '--dev','/dev','--proc','/proc','--ro-bind','/sys','/sys','--bind',str(group),str(group),
            '--ro-bind','/var/lib/clamav','/var/lib/clamav','--bind',str(root),'/work',
            '--chdir','/work','--tmpfs','/tmp','--clearenv','--setenv','HOME','/work/home',
            '--setenv','PATH','/usr/bin','--setenv','XDG_RUNTIME_DIR','/work/'+runtime.name,
            '--setenv','SYSTEMD_UNIT_PATH','/work/units','--setenv','SYSTEMD_LOG_TARGET','console',
            '--setenv','SYSTEMD_LOG_LEVEL','info','--setenv','XDG_DATA_HOME','/work/home/data',
            '--','/usr/lib/systemd/systemd','--user']
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            wait_for(process, (runtime/'timer-ready').exists, 8)
            yield process
        except Exception:
            log.seek(0)
            print(log.read().decode(errors='replace')[-2000:], file=sys.stderr)
            raise
        finally:
            process.kill()
            process.wait(timeout=10)
            # Confirm the actual manager has exited, not just its Bubblewrap supervisor.
            deadline = time.monotonic() + 5
            while True:
                try:
                    active = (group/'init.scope/cgroup.procs').read_text().strip()
                except FileNotFoundError:
                    break
                if not active:
                    break
                require(time.monotonic() < deadline, 'Isolated user manager did not exit')
                time.sleep(.05)


def exercise(root, group):
    units = root/'units'
    for folder in (units, root/'home', root/'scope', root/'state/koios-sentinel', root/'starts'):
        folder.mkdir(parents=True)
    (root/'scope/benign.txt').write_text('Koios isolated manager acceptance')
    shutil.copytree(REPO/'src/koios_sentinel', root/'src/koios_sentinel',
                    ignore=shutil.ignore_patterns('web', '__pycache__'))
    service = (REPO/'systemd/koios-sentinel.service').read_text()
    timer = (REPO/'systemd/koios-sentinel.timer').read_text()
    require('Persistent=true' in timer and 'OnCalendar=daily' in timer, 'Expected persistent daily timer')
    service = service.replace('%h/.local/state','/work/state').replace('%h/Downloads /tmp /var/tmp','/work/scope')
    service = service.replace('ExecStart=%h/.local/share/koios-sentinel/venv/bin/koios-sentinel',
                              'Environment=PYTHONPATH=/work/src\nExecStartPre=/usr/bin/touch /work/starts/${INVOCATION_ID}\n'
                              'ExecStart=/usr/bin/python3 -m koios_sentinel')
    service = service.replace('StandardError=journal','StandardError=inherit')
    service += '\nExecStartPost=/usr/bin/touch /work/state/koios-sentinel/scan-finished\n'
    service = service.replace('ReadWritePaths=', 'ReadWritePaths=/work/starts ')
    require('scan --retry /work/scope' in service, 'Fixture scope missing')
    (units/'default.target').write_text('[Unit]\nDefaultDependencies=no\nWants=timer-ready.service\n')
    (units/'timer-ready.service').write_text(
        '[Unit]\nRequires=koios-sentinel.timer\nAfter=koios-sentinel.timer\n'
        '[Service]\nType=oneshot\nExecStart=/usr/bin/touch %t/timer-ready\n')
    for name in ('basic','timers','sockets','paths','shutdown'):
        (units/(name+'.target')).write_text('[Unit]\nDefaultDependencies=no\n')
    (units/'koios-sentinel.service').write_text(service)
    due = int(time.time())+8
    calendar = datetime.fromtimestamp(due, timezone.utc).strftime('%H:%M:%S UTC')
    timer = timer.replace('OnCalendar=daily','OnCalendar=*-*-* '+calendar).replace(
        'RandomizedDelaySec=15m','RandomizedDelaySec=0\nAccuracySec=1s')
    (units/'koios-sentinel.timer').write_text(timer)
    stamp = root/'home/data/systemd/timers/stamp-koios-sentinel.timer'
    database = root/'state/koios-sentinel/sentinel.sqlite3'

    def reports():
        if not database.exists():
            return []
        with sqlite3.connect(database) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='reports'").fetchone():
                return []
            return [json.loads(row[0]) for row in db.execute('SELECT body FROM reports')]

    with manager(root, group, 1) as first:
        wait_for(first, stamp.exists, 5)
        require(stamp.stat().st_mtime < due, 'Initial stamp is too late')
    require(time.time() < due, 'Manager stopped after the deadline')
    time.sleep(max(0, due+1-time.time()))
    require(time.time() > due and not list((root/'starts').iterdir()), 'Deadline was not missed')
    restarted = time.time()
    with manager(root, group, 2) as second:
        wait_for(second, (root/'state/koios-sentinel/scan-finished').exists, 150)
        data = reports()
        require(len(data) == 1 and stamp.stat().st_mtime >= due, 'Missing catch-up evidence')
        report = data[0]
        require(datetime.fromisoformat(report['started_at']).timestamp() >= restarted and
                report['status']=='completed' and report['files_scanned']==report['files_discovered']==1
                and not report['findings'], 'Unexpected recovery report')
    with manager(root, group, 3) as third:
        time.sleep(3)
        require(third.poll() is None and reports()==data and len(list((root/'starts').iterdir()))==1,
                'Duplicate activation or manager failure')
    print(json.dumps(dict(missed=due,restarted=restarted,started=report['started_at'],
                          managers=3,checked=1,reports=1,duplicate=False)))


if __name__ == '__main__':
    if sys.argv[1:] in ([], ['--record']):
        name = 'koios-accept-'+uuid.uuid4().hex+'.scope'
        proc = subprocess.run(['systemd-run','--user','--scope','--quiet','--unit='+name,
                               '-p','Delegate=yes',sys.executable,__file__,name],
                              stdout=subprocess.PIPE, text=True)
        if proc.returncode:
            sys.exit(proc.returncode)
        result = json.loads(proc.stdout)
        if '--record' in sys.argv:
            from koios_sentinel.policy import Policy
            from koios_sentinel.store import Store
            policy = Policy(Store())
            with policy.store.connect() as db:
                policy._audit(db, 'isolated_manager_catch_up', details=result)
        print(json.dumps(result))
        sys.exit(0)
    group = Path('/sys/fs/cgroup'+Path('/proc/self/cgroup').read_text().strip().split(':')[-1])
    require(group.name == sys.argv[1] and group.name.startswith('koios-accept-')
            and group.name.endswith('.scope'), 'Missing isolated delegation')
    with tempfile.TemporaryDirectory(prefix='koios-restart-') as tmp:
        exercise(Path(tmp), group)
