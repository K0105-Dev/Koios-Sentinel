"""Offline ClamAV definition replacement and recovery in a disposable directory."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from .recovery import durable_write, interrupt

MARKER = b'Koios disposable definition rollback fixture 1234567890'
RULE = f'KoiosRollbackFixture:0:*:{MARKER.hex()}\n'.encode()


def manifest(directory):
    files = {}
    for file in directory.iterdir():
        if file.suffix not in ('.cld', '.cvd', '.ndb'):
            continue
        if file.is_symlink() or not file.is_file():
            raise ValueError('Unexpected definition file type')
        with file.open('rb') as stream:
            files[file.name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    if not all(any(name in files for name in (base+'.cld', base+'.cvd')) for base in ('main', 'daily')):
        raise ValueError('Missing main or daily ClamAV database')
    return files


def verify(root, expected, detection):
    active = root / 'active'
    if manifest(active) != expected:
        raise ValueError('Unexpected definition files after interruption')
    try:
        scan = subprocess.run(['/usr/bin/clamscan', '--database=' + str(active), '--no-summary',
                               str(root / 'sample.txt')], capture_output=True, timeout=120,
                              env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin', 'TMPDIR': str(root)})
    except subprocess.TimeoutExpired as exc:
        raise ValueError('ClamAV verification timed out') from exc
    if (scan.returncode != int(detection) or scan.stderr or
            (detection and b'KoiosRollbackFixture.UNOFFICIAL FOUND' not in scan.stdout) or
            (not detection and not scan.stdout.rstrip().endswith(b': OK'))):
        raise ValueError('Unexpected ClamAV fixture scan result')


def switch(root, generation):
    (root / 'next').symlink_to(generation, target_is_directory=True)
    os.replace(root / 'next', root / 'active')
    os._exit(73)


def drill():
    source = Path('/var/lib/clamav')
    original = manifest(source)
    with tempfile.TemporaryDirectory(prefix='koios-definition-') as directory:
        root = Path(directory)
        previous, staged = root / 'previous', root / 'staged'
        previous.mkdir()
        for name in original:
            shutil.copyfile(source / name, previous / name, follow_symlinks=False)
        if manifest(previous) != original or manifest(source) != original:
            raise ValueError('ClamAV definitions changed during backup')
        (root / 'active').symlink_to('previous', target_is_directory=True)
        durable_write(root / 'sample.txt', MARKER)
        verify(root, original, False)
        shutil.copytree(previous, staged)
        with (staged / 'koios-drill.ndb').open('xb') as stream:
            stream.write(RULE)
        replacement = {**original, 'koios-drill.ndb': hashlib.sha256(RULE).hexdigest()}
        interrupt(switch, root, 'staged')
        verify(root, replacement, True)
        if manifest(previous) != original:
            raise ValueError('Backup changed before rollback')
        interrupt(switch, root, 'previous')
        verify(root, original, False)
        return dict(scope='disposable database copies', files=len(original),
                    interrupted_after=['activation', 'rollback'], fixture_detected=True,
                    original_restored=True, system_database_modified=False)
