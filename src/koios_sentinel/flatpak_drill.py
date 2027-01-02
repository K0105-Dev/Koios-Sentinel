"""Disposable Flatpak runtime. Never target the actual desktop installation."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from .policy import Action
from .recovery import Journal, interrupt
from .store import Store

NAME = 'org.koios.RollbackFixture'


class Fixture:
    def __init__(self, root):
        self.root = root
        self.repo = root / 'user/repo'
        self.backup = root / 'backup'
        self.env = dict(PATH=os.environ['PATH'], HOME=str(root), LC_ALL='C',
                        XDG_RUNTIME_DIR=str(root), FLATPAK_USER_DIR=str(root / 'user'),
                        FLATPAK_SYSTEM_DIR=str(root / 'system'))
        if 'LD_LIBRARY_PATH' in os.environ:
            self.env['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']
        self.ref = f"runtime/{NAME}/{self.flatpak('--default-arch')}/stable"

    def run(self, *args):
        try:
            return subprocess.run(args, cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                  check=True, capture_output=True, text=True, timeout=5).stdout.strip()
        except subprocess.SubprocessError as exc:
            raise ValueError(f'Fixture command failed: {args[0]} {args[1]} {exc.stderr}') from exc

    def flatpak(self, *args):
        return self.run('flatpak', *args)

    def ostree(self, repo, *args):
        return self.run('ostree', '--repo=' + str(repo), *args)

    def publish(self, version):
        (self.root / 'build/usr/share/version').write_text(version)
        self.flatpak('build-export', '--runtime', 'remote', 'build', 'stable')
        return self.ostree('remote', 'rev-parse', self.ref)

    def prepare(self):
        (self.root / 'build/usr/share').mkdir(parents=True)
        (self.root / 'build/files').mkdir()
        runtime = self.ref.removeprefix('runtime/')
        (self.root / 'build/metadata').write_text(
            f'[Runtime]\nname={NAME}\nruntime={runtime}\nsdk={runtime}\n')
        old = self.publish('1')
        self.flatpak('remote-add', '--user', '--no-gpg-verify', 'fixture', (self.root / 'remote').as_uri())
        self.flatpak('install', '--user', '--noninteractive', 'fixture', self.ref)
        time.sleep(1)
        new = self.publish('2')
        if old == new or not all(re.fullmatch('[a-f0-9]{64}', v) for v in (old, new)):
            raise ValueError('Invalid fixture commits')
        return old, new

    def deployed(self):
        path = Path(self.flatpak('info', '--user', '--show-location', self.ref)).resolve()
        if not path.is_relative_to(self.root / 'user'):
            raise ValueError('Unexpected Flatpak installation')
        commit = self.flatpak('info', '--user', '--show-commit', self.ref)
        return commit, (path / 'files/share/version').read_text()

    def snapshot(self, old):
        self.ostree(self.backup, 'init', '--mode=archive')
        self.ostree(self.backup, 'pull-local', '--untrusted', self.repo, old)
        self.ostree(self.backup, 'refs', '--create=' + self.ref, old)

    def verify_backup(self, old, version='1'):
        self.ostree(self.backup, 'fsck')
        if (self.ostree(self.backup, 'rev-parse', self.ref) != old
                or self.ostree(self.backup, 'cat', old, '/files/share/version') != version):
            raise ValueError('Rollback snapshot changed')


def action(ref, old, new, original):
    return Action('restore' if original else 'install_update', ref,
                  dict(adapter='flatpak_drill', original=original, installed=new if original else old,
                       target=old if original else new), 'Test interrupted Flatpak recovery in private state')


def worker(root, identifier, old, new, original):
    fixture = Fixture(root)
    journal = Journal(Store(root / 'state'))
    if fixture.deployed() != ((new, '2') if original else (old, '1')):
        raise ValueError('Unexpected starting deployment')
    journal._claim_fixture(identifier, action(fixture.ref, old, new, original), original)
    if not original:
        fixture.snapshot(old)
    fixture.verify_backup(old)
    if original:
        # Recreate the private tracking ref. --no-pull alone follows the cached ref.
        fixture.ostree(fixture.repo, 'pull-local', '--untrusted', '--remote=fixture', fixture.backup, fixture.ref)
        if fixture.ostree(fixture.repo, 'rev-parse', 'fixture:' + fixture.ref) != old:
            raise ValueError('Unexpected local rollback target')
        options = ['--no-pull']
    else:
        journal.transition(identifier, 'preparing_backup', 'applying', dict(backup_verified=True))
        options = ['--commit=' + new]
    fixture.flatpak('update', '--user', '--noninteractive', '--no-related', '--no-deps', *options, fixture.ref)
    os._exit(73)


def drill():
    with tempfile.TemporaryDirectory(prefix='koios-flatpak-') as directory:
        root = Path(directory)
        fixture = Fixture(root)
        old, new = fixture.prepare()
        journal = Journal(Store(root / 'state'))
        original = None
        for expected in ((new, '2'), (old, '1')):
            request = journal.policy.request(action(fixture.ref, old, new, original))
            identifier = request['id']
            journal.policy.decide(identifier, request['fingerprint'], True)
            interrupt(worker, root, identifier, old, new, original)
            journal = Journal(Store(root / 'state'))
            if journal.inspect(identifier)['phase'] != 'applying' or fixture.deployed() != expected:
                raise ValueError('Interrupted deployment could not be verified')
            fixture.verify_backup(old)
            if original:
                journal.finish_restore(original, identifier, dict(actual='previous', backup_verified=True))
            else:
                original = identifier
                journal.transition(original, 'applying', 'review_required',
                                   dict(actual='replacement', backup_verified=True))
                (root / 'remote').rename(root / 'unavailable')
                fixture.ostree(fixture.repo, 'prune', '--refs-only')
                if (fixture.repo / 'objects' / old[:2] / (old[2:] + '.commit')).exists():
                    raise ValueError('Old commit still cached. Cannot prove independent recovery.')
        return dict(scope='Disposable Flatpak runtime', restored=journal.inspect(original)['phase'] == 'restored',
                    offline_restore=True, previous=old, replacement=new, audit=list(reversed(journal.policy.history())))
