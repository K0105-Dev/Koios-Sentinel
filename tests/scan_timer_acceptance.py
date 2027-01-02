"""Exercise real systemd user timers using unique disposable units."""
from pathlib import Path
import os
import subprocess
import sys
import time
import uuid

from koios_sentinel import scan_control as sc
from koios_sentinel.pilot import timer_invocation


def ctl(*args):
    subprocess.run(['/usr/bin/systemctl', '--user', *args], check=True, timeout=15)


def check(action):
    return sc.linux(action, Path.home(), subprocess.run)


def main():
    name = 'koios-schedule-drill-' + uuid.uuid4().hex
    sc.TIMER = name + '.timer'
    sc.SERVICE = name + '.service'
    sc.MANUAL = name + '-manual.service'
    units = Path.home() / '.config/systemd/user'
    timer, service = units / sc.TIMER, units / sc.SERVICE
    manual = units / sc.MANUAL
    drop = units / (sc.TIMER + '.d')
    evidence = drop / 'activations'
    extra = drop / '90-external.conf'
    stamp = Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local/share')) / 'systemd/timers' / ('stamp-' + timer.name)
    enabled = units / 'timers.target.wants' / timer.name
    drop.mkdir()
    try:
        service.write_text('[Unit]\nRefuseManualStart=yes\n[Service]\nType=oneshot\nRestartForceExitStatus=75\nRestartSec=1s\n'
                           f'ExecStart="{sys.executable}" "{Path(__file__).resolve()}" {name} "{evidence}"\n')
        manual.write_text(service.read_text().replace('RefuseManualStart=yes', 'RefuseManualStart=no'))
        timer.write_text('[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n')
        enabled.parent.mkdir(exist_ok=True)
        enabled.symlink_to(timer)
        ctl('daemon-reload')
        ctl('start', timer.name)
        for choice in ('twice_daily', 'weekly', 'daily'):
            assert check(choice)['frequency'] == choice
            assert check('status')['frequency'] == choice
        extra.write_text('[Timer]\nOnCalendar=hourly\n')
        ctl('daemon-reload')
        ctl('restart', timer.name)
        assert check('status')['timer_state'] == 'custom'
        try:
            check('weekly')
        except ValueError:
            pass
        else:
            raise AssertionError('Unexpected extra trigger was ignored')
        extra.unlink()
        enabled.unlink()
        ctl('daemon-reload')
        assert check('status')['timer_state'] == 'not_enabled'
        ctl('stop', timer.name)
        assert check('status')['timer_state'] == 'inactive'
        (drop / '80-koios-frequency.conf').unlink()
        timer.write_text('[Timer]\nOnActiveSec=1s\nAccuracySec=50ms\n')
        ctl('daemon-reload')
        ctl('start', timer.name)

        def wait_for(count):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                events = evidence.read_text().splitlines() if evidence.exists() else []
                if len(events) >= count:
                    return events
                time.sleep(0.1)
            raise RuntimeError(f'Expected {count} activations, got {events}')

        assert wait_for(2) == ['timer', 'timer']
        assert subprocess.run(['systemctl','--user','start',service.name], capture_output=True).returncode != 0
        check('start')
        assert wait_for(3) == ['timer', 'timer', 'manual']
        ctl('stop', timer.name, service.name, manual.name)
        check('start')
        assert wait_for(4) == ['timer', 'timer', 'manual', 'manual']
        assert check('status')['timer_state'] == 'inactive'
        print('Schedules, external overrides, timer retry and separate manual activation passed')
    finally:
        subprocess.run(['/usr/bin/systemctl', '--user', 'stop', timer.name, service.name, manual.name], timeout=15)
        subprocess.run(['/usr/bin/systemctl', '--user', 'clean', '--what=state', timer.name],
                       capture_output=True, timeout=15)
        for path in (enabled, timer, service, manual, stamp, evidence, extra, drop / '80-koios-frequency.conf'):
            path.unlink(missing_ok=True)
        drop.rmdir()
        ctl('daemon-reload')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        main()
    else:
        target = Path(sys.argv[2])
        first = not target.exists()
        with target.open('a') as out:
            print('timer' if timer_invocation(sys.argv[1]) else 'manual', file=out)
        raise SystemExit(75 if first else 0)
