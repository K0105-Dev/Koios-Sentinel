"""Exercise real dpkg transactions only against a private, script-free fixture."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

from .policy import Action
from .recovery import Journal, interrupt
from .store import Store

NAME = 'koios-drill'
PAYLOAD = 'usr/share/koios-drill/version'


def run(work, command, *args):
    argv = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent',
            '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
            '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp',
            '--bind', str(work), '/work', '--chdir', '/work', '/usr/bin/' + command, *args]
    try:
        result = subprocess.run(argv, env={'PATH': '/usr/sbin:/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/tmp'},
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
    except subprocess.SubprocessError as exc:
        raise ValueError(f'Isolated {command} failed. Check Bubblewrap and user namespace support.') from exc
    return result.stdout.decode().strip()


def prepare(work):
    admin = work / 'root/var/lib/dpkg'
    admin.mkdir(parents=True)
    (admin / 'status').touch()
    for version in ('1', '2'):
        source = work / ('source' + version)
        (source / 'DEBIAN').mkdir(parents=True)
        (source / 'DEBIAN').chmod(0o755)
        (source / 'DEBIAN/control').write_text(
            f'Package: {NAME}\nVersion: {version}\nArchitecture: all\n'
            'Maintainer: Koios <test@example.invalid>\nDescription: Disposable recovery fixture\n')
        (source / PAYLOAD).parent.mkdir(parents=True)
        (source / PAYLOAD).write_text(version)
        run(work, 'dpkg-deb', '--build', source.name, version + '.deb')
    install(work, '1')


def hashes(work):
    return {v: hashlib.sha256((work / (v + '.deb')).read_bytes()).hexdigest() for v in ('1', '2')}


def install(work, version, simulate=False):
    run(work, 'dpkg', '--root=/work/root', '--force-not-root', '--log=/work/dpkg.log',
        '--no-triggers', *(['--no-act'] if simulate else []), '--install', version + '.deb')


def inspect(work):
    status = run(work, 'dpkg-query', '--admindir=/work/root/var/lib/dpkg',
                 '--show', '--showformat=${Status} ${Version}', NAME)
    for version in ('1', '2'):
        if status == 'install ok installed ' + version and (work / 'root' / PAYLOAD).read_bytes() == version.encode():
            return version
    return 'unknown'


def package_action(archives, original=None):
    return Action('restore' if original else 'install_update', NAME,
                  dict(adapter='isolated_dpkg_drill', archives=archives, original=original,
                       previous='2' if original else '1', replacement='1' if original else '2',
                       recovery='Verify retained package, database and payload'),
                  'Exercise disposable package rollback' if original else 'Exercise disposable package upgrade',
                  reversible=True)


def worker(folder, request, archives, original):
    work = folder / 'work'
    journal = Journal(Store(folder / 'state'))
    journal.claim_drill(request, bool(original), original, hashes(work))
    if not original:
        journal.transition(request, 'preparing_backup', 'applying', {'backup_verified': hashes(work) == archives})
    if hashes(work) != archives or inspect(work) != ('2' if original else '1'):
        raise ValueError('Package evidence changed')
    if any(journal.store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
        raise ValueError('Work paused')
    install(work, '1' if original else '2')
    os._exit(73)


def drill():
    with tempfile.TemporaryDirectory(prefix='koios-package-') as directory:
        folder = Path(directory)
        work = folder / 'work'
        prepare(work)
        archives = hashes(work)
        journal = Journal(Store(folder / 'state'))
        original = None
        results = []
        for previous, target in [('1', '2'), ('2', '1')]:
            install(work, target, simulate=True)
            if inspect(work) != previous or hashes(work) != archives:
                raise ValueError('Package simulation changed the fixture')
            req = journal.policy.request(package_action(archives, original))
            journal.policy.decide(req['id'], req['fingerprint'], True)
            interrupt(worker, folder, req['id'], archives, original)
            journal = Journal(Store(folder / 'state'))
            version = inspect(work)
            evidence = dict(actual={'1': 'previous', '2': 'replacement'}.get(version, 'unknown'),
                            installed=version, backup_verified=hashes(work) == archives,
                            interrupted_step='restoring' if original else 'applying')
            if original:
                journal.finish_restore(original, req['id'], evidence)
            else:
                original = req['id']
                journal.transition(original, 'applying', 'review_required', evidence)
            if version != target or not evidence['backup_verified']:
                raise ValueError('Unexpected state after package interruption')
            results.append(evidence)
        return dict(scope='isolated dpkg fixture', transactions=results,
                    restored=journal.inspect(original)['phase'] == 'restored',
                    audit=list(reversed(journal.policy.history())))
