"""Scan / with real ClamAV, physical AC evidence and a disposable mount namespace."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import koios_sentinel
from koios_sentinel.jobs import ac_power, resource_reason
from koios_sentinel.store import Store, redacted


def exercise(root):
    if ac_power() != 'ac' or resource_reason():
        raise RuntimeError('Requires AC and available CPU and memory')
    for directory in ('run', 'dev', 'proc', 'sys', 'tmp', 'var/lib', 'home/test', 'etc',
                      'store/private/inner', 'media', 'parent', 'direct', 'nested', 'local'):
        (root / directory).mkdir(parents=True, exist_ok=True)
    for link, target in [('usr', 'run/usr'), ('lib', 'usr/lib'), ('lib64', 'usr/lib64'),
                         ('var/lib/clamav', '/run/definitions')]:
        (root / link).symlink_to(target)
    for name in ('etc/sample.conf', 'home/test/readme.txt', 'store/public', 'local/file'):
        (root / name).write_text('public fixture\n')
    (root / 'store/private/inner/private-marker').write_text('state fixture\n')
    sandbox = [
        'bwrap', '--die-with-parent', '--unshare-all', '--bind', root, '/',
        '--proc', '/proc', '--dev', '/dev', '--ro-bind', '/sys', '/sys',
        '--ro-bind', '/usr', '/run/usr', '--ro-bind', '/var/lib/clamav', '/run/definitions',
        '--ro-bind', Path(koios_sentinel.__file__).parent, '/run/src/koios_sentinel',
        '--ro-bind', root / 'store', '/parent', '--ro-bind', root / 'store/private', '/direct',
        '--ro-bind', root / 'store/private/inner', '/nested', '--tmpfs', '/media',
        '--chdir', '/', '--clearenv', '--setenv', 'HOME', '/home/test',
        '--setenv', 'PATH', '/usr/bin', '--setenv', 'PYTHONPATH', '/run/src',
        '/usr/bin/python3', '-B', '-m', 'koios_sentinel', '--state-dir', '/store/private', 'jobs']
    def invoke(*args, code=0):
        result = subprocess.run(sandbox + list(args), capture_output=True, text=True, timeout=180)
        assert result.returncode == code, (result.returncode, result.stderr, result.stdout)
        return json.loads(result.stdout)

    invoke('configure-weekly', '/')
    assert invoke('run', code=2)['state'] == 'incomplete'
    report, = Store(root / 'store/private').reports()
    assert report['scope'] == ['/'] and not report['errors'] and not report['findings']
    # Four public fixture files plus the public file under the parent bind.
    assert report['files_scanned'] == report['files_discovered'] == 5, redacted(report)
    gaps = {gap['path'] for gap in report['skipped'] if gap['reason'] == 'Excluded mount or runtime scope'}
    assert gaps == {'/proc', '/sys', '/dev', '/run', '/media', '/store/private',
                    '/direct', '/parent/private', '/nested'}, gaps
    assert 'private-marker' not in json.dumps(report)
    assert invoke('run')['state'] == 'not_due'
    print('Root scan checked five public paths, excluded private aliases and skipped the duplicate run.')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run with assertions enabled')
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix='.koios-root-') as tmp:
        exercise(Path(tmp))
