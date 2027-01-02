"""Exercise real systemd user timers using unique disposable units."""
from pathlib import Path
import subprocess
import uuid

from koios_sentinel import scan_control as sc


def ctl(*args):
    subprocess.run(['/usr/bin/systemctl', '--user', *args], check=True, timeout=15)


def check(action):
    return sc.linux(action, Path.home(), subprocess.run)


def main():
    name = 'koios-schedule-drill-' + uuid.uuid4().hex
    sc.TIMER = name + '.timer'
    sc.SERVICE = name + '.service'
    units = Path.home() / '.config/systemd/user'
    timer, service = units / sc.TIMER, units / sc.SERVICE
    drop = units / (sc.TIMER + '.d')
    extra = drop / '90-external.conf'
    enabled = units / 'timers.target.wants' / timer.name
    drop.mkdir()
    try:
        service.write_text('[Service]\nType=oneshot\nExecStart=/usr/bin/true\n')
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
        check('start')
        assert check('status')['timer_state'] == 'inactive'
        print('Three schedules, conflicting override, disabled login, stopped timer and manual request passed')
    finally:
        subprocess.run(['/usr/bin/systemctl', '--user', 'stop', timer.name, service.name], timeout=15)
        subprocess.run(['/usr/bin/systemctl', '--user', 'clean', '--what=state', timer.name],
                       capture_output=True, timeout=15)
        for path in (enabled, timer, service, extra, drop / '80-koios-frequency.conf'):
            path.unlink(missing_ok=True)
        drop.rmdir()
        ctl('daemon-reload')



if __name__ == '__main__':
    main()
