"""Local, read-only verification of individual ClamAV findings."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess

from .policy import Action

LIMIT = 16 * 1024 * 1024


def verify_detection(data, signature):
    try:
        result = subprocess.run(['/usr/bin/clamscan', '--stdout', '--no-summary', '-'],
                                input=data, capture_output=True, timeout=90,
                                env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    except subprocess.TimeoutExpired as exc:
        raise ValueError('ClamAV verification timed out') from exc
    expected = f'stdin: {signature} FOUND'.encode()
    if result.returncode != 1 or result.stderr or result.stdout.strip() != expected:
        raise ValueError('ClamAV could not confirm the same detection. Review a fresh scan.')


def identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_size > LIMIT or info.st_mode & 0o6022):
        raise ValueError('Requires a single-link, owner-controlled regular file up to 16 MiB')
    return dict(device=info.st_dev, inode=info.st_ino, size=info.st_size, mode=stat.S_IMODE(info.st_mode),
                uid=info.st_uid, gid=info.st_gid, mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns)


def open_target(path):
    """Pin each directory in turn and reject symlinks even after the preview path check."""
    directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH
    parent = os.open('/', directory_flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.fdopen(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=parent), 'rb')
    finally:
        os.close(parent)


def quarantine_preview(store, report_id, number):
    if store.setting('emergency_stop', False):
        raise ValueError('Emergency stop is active')
    if not isinstance(report_id, str) or type(number) is not int or number < 1:
        raise ValueError('Select a numbered scan finding')
    report = store.get(report_id)
    if not report or report['event_type'] != 'scan' or number > len(report['findings']):
        raise ValueError('Scan finding unavailable')
    finding = report['findings'][number - 1]
    signature = finding.get('signature')
    if not signature or not signature.isprintable() or signature.startswith(('Heuristics.Limits.', 'Heuristics.Encrypted.')):
        raise ValueError('A confirmed detection is required')
    path = Path(finding['path'])
    downloads = Path.home() / 'Downloads'
    if (not path.is_absolute() or not path.is_relative_to(downloads) or path.resolve(strict=True) != path
            or path.is_relative_to(store.directory.resolve()) or not str(path).isprintable()):
        raise ValueError('Only local Downloads files without symlinks are supported')
    before = identity(path.lstat())
    with open_target(path) as source:
        if identity(os.fstat(source.fileno())) != before:
            raise ValueError('File changed while opening')
        data = source.read(LIMIT + 1)
        if len(data) != before['size']:
            raise ValueError('File size changed')
        verify_detection(data, signature)
        if (identity(os.fstat(source.fileno())) != before or identity(path.lstat()) != before
                or path.resolve(strict=True) != path):
            raise ValueError('File changed during verification')
    digest = hashlib.sha256(data).hexdigest()
    return Action('quarantine', str(path), {
        'adapter': 'clamav_quarantine_review', 'report_id': report_id, 'finding': number,
        'signature': signature, 'sha256': digest, 'identity': before,
        'destination': str(store.directory.resolve() / 'quarantine' / digest),
        'risk': 'Removing the original path could interrupt an application. False positives are possible.',
        'recovery': 'Restoration would require a separate decision and an unoccupied original path.',
        'simulation_only': True,
    }, 'Review isolation of one locally reconfirmed detection', disruptive=True, reversible=False)
