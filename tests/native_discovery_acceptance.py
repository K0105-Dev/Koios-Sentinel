"""Run native CUPS and Samba clients with no external network or desktop sockets."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

from koios_sentinel.alerts import Alerts
from koios_sentinel.incidents import Incidents
from koios_sentinel.store import Store, redacted


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    host = 'koios-missing.invalid'
    (root / 'hosts').write_text('127.0.0.1 localhost\n')
    (root / 'nsswitch.conf').write_text('hosts: files\n')
    isolate = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--ro-bind', '/usr', '/usr',
               '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
               '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp', '--tmpfs', '/run',
               '--ro-bind', str(root / 'hosts'), '/etc/hosts',
               '--ro-bind', str(root / 'nsswitch.conf'), '/etc/nsswitch.conf',
               '--clearenv', '--setenv', 'LC_ALL', 'C', '--setenv', 'HOME', '/tmp', '--chdir', '/tmp']
    clients = [
        ('Printing', ['/usr/bin/lpstat', '-h', host, '-a'], b'Scheduler is not running'),
        ('File sharing', ['/usr/bin/smbclient', '--configfile=/dev/null', '-N', '-U', '%',
                          '-R', 'host', '-L', host], b'Connection to koios-missing.invalid failed')]
    for label, client, message in clients:
        args = [sys.executable, '-m', 'koios_sentinel', '--state-dir', directory,
                'watch-app', '--discovery-code', '1', '--dependency', host, label, '--']
        run = subprocess.run(args + isolate + client, capture_output=True, timeout=15)
        assert run.returncode == 1 and message in run.stdout + run.stderr, run
    store = Store(root)
    sharing, printing = store.reports()
    assert sharing['incident_id'] == printing['incident_id']
    assert sharing['affected_apps'] == ['File sharing', 'Printing']
    for report in (sharing, printing):
        assert report['symptom'] == 'discovery' and report['evidence']['main_exit_status'] == 1
        assert host not in json.dumps(redacted(report))
        assert 'print_queue' not in report['evidence']
    assert len(Alerts(store).items()) == 1
    with store.connect() as db:
        assert db.execute('SELECT count(*) FROM discovery_runs').fetchone()[0] == 0
    check = Incidents(store).recheck(printing['id'])
    assert 'hosts_addresses' in check['evidence'] and 'print_queue' not in check['evidence']
    print('CUPS and Samba discovery failures shared one incident and one alert. No repair ran.')
