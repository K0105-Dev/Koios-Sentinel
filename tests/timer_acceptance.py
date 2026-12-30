"""Live user-manager acceptance with unique units and a disposable ClamAV scope."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid


def ctl(*args, check=True):
    return subprocess.run(['systemctl', '--user', *args], check=check, capture_output=True,
                          text=True, timeout=15).stdout.strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    repo = Path(__file__).resolve().parents[1]
    worker = Path.home() / '.local/share/koios-sentinel/venv/bin/koios-sentinel'
    require(worker.is_file(), 'Install the Linux worker first')
    name = 'koios-catchup-' + uuid.uuid4().hex
    units = Path(os.environ['XDG_RUNTIME_DIR']) / 'systemd/user'
    units.mkdir(parents=True, exist_ok=True)
    service, timer = (units / (name + ext) for ext in ('.service', '.timer'))
    stamp = Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local/share')) / 'systemd/timers' / ('stamp-' + timer.name)
    with tempfile.TemporaryDirectory(dir=units.parent, prefix='koios-accept-') as tmp:
        root = Path(tmp)
        state = root / 'koios-sentinel'
        state.mkdir(mode=0o700)
        scope = root / 'scope'
        scope.mkdir()
        (scope / 'benign.txt').write_text('Koios timer acceptance fixture')
        def reports():
            return json.loads(subprocess.check_output([worker, '--state-dir', state, 'history'], timeout=10))
        service_text = (repo / 'systemd/koios-sentinel.service').read_text()
        timer_text = (repo / 'systemd/koios-sentinel.timer').read_text()
        require('Persistent=true' in timer_text, 'Daily timer lost persistence')
        service_text = service_text.replace('%h/.local/state', str(root)).replace(
            '%h/Downloads /tmp /var/tmp', str(scope)).replace('%t/koios-sentinel', '%t/' + name).replace(
            'RuntimeDirectory=koios-sentinel', 'RuntimeDirectory=' + name)
        require('scan --retry ' + str(scope) in service_text and 'XDG_STATE_HOME=' + str(root) in service_text,
                'Could not isolate scan and state')
        due = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=8)
        timer_text = timer_text.replace('OnCalendar=daily', 'OnCalendar=*-*-* ' + due.strftime('%H:%M:%S UTC')).replace(
            'RandomizedDelaySec=15m', 'RandomizedDelaySec=0\nAccuracySec=1s')
        try:
            service.write_text(service_text)
            timer.write_text(timer_text)
            ctl('daemon-reload')
            ctl('start', timer.name)
            require(stamp.exists() and stamp.stat().st_mtime < due.timestamp(), 'No pre-deadline persistent stamp')
            ctl('stop', timer.name)
            require(time.time() < due.timestamp(), 'Missed test setup window')
            time.sleep(max(0, due.timestamp() + 2 - time.time()))
            require(not reports(), 'Unexpected scan while timer was stopped')
            restarted = time.time()
            ctl('start', timer.name)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                data = reports()
                if data and ctl('is-active', service.name, check=False) == 'inactive':
                    break
                time.sleep(1)
            else:
                raise RuntimeError('Catch-up scan did not finish')
            require(len(data) == 1 and data[0]['status'] == 'completed' and
                    data[0]['files_scanned'] == data[0]['files_discovered'] == 1 and
                    data[0]['finding_count'] == 0, 'Unexpected catch-up coverage')
            started = datetime.fromisoformat(data[0]['started_at']).timestamp()
            require(started >= restarted and stamp.stat().st_mtime >= due.timestamp(), 'Unverified catch-up timing')
            ctl('restart', timer.name)
            time.sleep(2)
            require(reports() == data and ctl('is-active', service.name, check=False) == 'inactive',
                    'Duplicate catch-up on restart')
            print(json.dumps(dict(missed=due.isoformat(), started=data[0]['started_at'],
                                  checked=1, reports=1, duplicate=False)))
        finally:
            ctl('stop', timer.name, service.name, check=False)
            ctl('reset-failed', service.name, timer.name, check=False)
            for path in (service, timer, stamp):
                path.unlink(missing_ok=True)
            ctl('daemon-reload')


if __name__ == '__main__':
    main()
