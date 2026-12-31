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


def install(work, version, simulate=False, unpack=False):
    run(work, 'dpkg', '--root=/work/root', '--force-not-root', '--log=/work/dpkg.log',
        '--no-triggers', *(['--no-act'] if simulate else []), '--unpack' if unpack else '--install', version + '.deb')


def inspect(work):
    status = run(work, 'dpkg-query', '--admindir=/work/root/var/lib/dpkg',
                 '--show', '--showformat=${Status} ${Version}', NAME)
    try:
        contents = (work / 'root' / PAYLOAD).read_bytes()
    except OSError:
        return 'unknown'
    for version in ('1', '2'):
        if contents == version.encode():
            if status == 'install ok installed ' + version:
                return version
            if status == 'install ok unpacked ' + version:
                return 'unpacked-' + version
    return 'unknown'


def package_action(archives, original=None, previous=None, unpack=False):
    previous = previous or ('2' if original else '1')
    return Action('restore' if original else 'install_update', NAME,
                  dict(adapter='isolated_dpkg_drill', archives=archives, original=original,
                       previous=previous, stage='unpack' if unpack else 'install',
                       replacement='1' if original else '2',
                       recovery='Verify retained package, database and payload'),
                  'Exercise disposable package rollback' if original else 'Exercise disposable package upgrade',
                  reversible=True)


def worker(folder, request, archives, original, previous, unpack):
    work = folder / 'work'
    journal = Journal(Store(folder / 'state'))
    journal.claim_drill(request, bool(original), original, hashes(work), previous, unpack)
    if not original:
        journal.transition(request, 'preparing_backup', 'applying', {'backup_verified': hashes(work) == archives})
    if hashes(work) != archives or inspect(work) != previous:
        raise ValueError('Package evidence changed')
    if any(journal.store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
        raise ValueError('Work paused')
    install(work, '1' if original else '2', unpack=unpack)
    os._exit(73)


def scenario(interrupt_at):
    with tempfile.TemporaryDirectory(prefix='koios-package-') as directory:
        folder = Path(directory)
        work = folder / 'work'
        prepare(work)
        archives = hashes(work)
        journal = Journal(Store(folder / 'state'))
        original = None
        results = []
        previous = '1'
        targets = ['2', '1', '1'] if interrupt_at == 'rollback' else ['2', '1']
        for index, target in enumerate(targets):
            unpack = (index == 0 and interrupt_at == 'upgrade') or (index == 1 and interrupt_at == 'rollback')
            install(work, target, simulate=True, unpack=unpack)
            if inspect(work) != previous or hashes(work) != archives:
                raise ValueError('Package simulation changed the fixture')
            req = journal.policy.request(package_action(archives, original, previous, unpack))
            journal.policy.decide(req['id'], req['fingerprint'], True)
            interrupt(worker, folder, req['id'], archives, original, previous, unpack)
            journal = Journal(Store(folder / 'state'))
            version = inspect(work)
            evidence = dict(actual={'1': 'previous', '2': 'replacement'}.get(version, 'unknown'),
                            package_state=version, installed=version if version in ('1', '2') else None,
                            backup_verified=hashes(work) == archives,
                            interrupted_step='restoring' if original else 'applying')
            if original:
                journal.finish_restore(original, req['id'], evidence)
            else:
                original = req['id']
                journal.transition(original, 'applying', 'review_required', evidence)
            expected_phase = 'restored' if original != req['id'] and not unpack else 'review_required'
            evidence['phase'] = journal.inspect(original)['phase']
            if evidence['phase'] != expected_phase:
                raise ValueError('Unexpected recovery decision')
            if version != ('unpacked-' if unpack else '') + target or not evidence['backup_verified']:
                raise ValueError('Unexpected state after package interruption')
            previous = version
            results.append(evidence)
        return dict(scope='isolated dpkg fixture', transactions=results,
                    restored=journal.inspect(original)['phase'] == 'restored',
                    audit=list(reversed(journal.policy.history())))


def drill():
    complete = scenario(None)
    complete['before_configuration'] = {phase: scenario(phase) for phase in ('upgrade', 'rollback')}
    return complete
