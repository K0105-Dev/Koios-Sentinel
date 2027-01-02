"""Per-user Linux release installation. Keep state separate from managed releases."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

BUNDLE = Path(__file__).resolve().parent
TIMERS = ['koios-sentinel' + suffix + '.timer' for suffix in
          ('', '-inventory', '-incidents', '-health', '-watchdog')]
DESKTOP = 'koios-sentinel-desktop.service'
MANUAL = 'koios-sentinel-manual.service'


def verify():
    expected = {}
    for line in (BUNDLE / 'SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ', 1)
        expected[name] = digest
    actual = {}
    for path in BUNDLE.rglob('*'):
        if path.is_symlink():
            raise ValueError('Unexpected bundle symlink')
        if path.is_file() and path != BUNDLE / 'SHA256SUMS':
            with path.open('rb') as stream:
                actual[str(path.relative_to(BUNDLE))] = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != expected:
        raise ValueError('Bundle file list or checksum mismatch')


def switch(link, target):
    temp = link.with_name('.swap-' + uuid.uuid4().hex)
    temp.symlink_to(target)
    os.replace(temp, link)


class Install:
    def __init__(self, home, offline):
        self.home = home
        self.offline = offline
        self.base = home / '.local/share/koios-sentinel/managed'
        self.active = self.base / 'current'
        self.previous = self.base / 'previous'
        self.units = home / '.config/systemd/user'
        self.state = home / '.local/state/koios-sentinel'

    def ctl(self, *args):
        if not self.offline:
            subprocess.run(['systemctl', '--user', *args], check=True, timeout=45)

    def release(self, link):
        if not link.is_symlink():
            if link.exists():
                raise ValueError('Unmanaged release path')
            return None
        path = link.readlink()
        if path.parent != self.base or not re.fullmatch('release-[a-f0-9]{32}', path.name) or path.is_symlink():
            raise ValueError('Invalid managed release pointer')
        if not (path / '.managed').is_file():
            raise ValueError('Missing release ownership marker')
        return path

    def links(self, release):
        links = {self.home / '.local/bin/koios-sentinel': self.active / 'venv/bin/koios-sentinel'}
        for path in (release / 'systemd').rglob('*'):
            if not path.is_file():
                continue
            relative = path.relative_to(release / 'systemd')
            target = self.units / relative
            if path.suffix == '.desktop':
                target = self.home / '.config/autostart' / path.name
            links[target] = self.active / 'systemd' / relative
        for name in TIMERS:
            links[self.units / 'timers.target.wants' / name] = self.units / name
        for path, source in links.items():
            if path.is_symlink():
                if path.readlink() != source:
                    raise ValueError(f'Foreign link at {path}')
            elif path.exists():
                raise ValueError(f'Existing file at {path}')
        return links

    def shortcut(self):
        desktop = self.home / 'Desktop'
        if not self.offline and shutil.which('xdg-user-dir'):
            configured = subprocess.check_output(['xdg-user-dir', 'DESKTOP'], text=True).strip()
            if configured and Path(configured).is_absolute():
                desktop = Path(configured)
        path = desktop / 'Koios Sentinel.desktop'
        binary = self.home / '.local/bin/koios-sentinel'
        escaped = str(binary).replace('%', '%%')
        for char in ('\\', '"', '$', '`'):
            escaped = escaped.replace(char, '\\' + char)
        escaped = escaped.replace('\\', '\\\\')
        entry = ('[Desktop Entry]\nType=Application\nName=Koios Sentinel\n'
                 'Comment=Open the dashboard and manage scans\nIcon=security-high\n'
                 f'Exec="{escaped}" open-dashboard\nTerminal=false\n')
        return path, entry.encode()

    def add_shortcut(self):
        path, content = self.shortcut()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.read_bytes() != content)):
            raise ValueError(f'Existing desktop launcher at {path}')
        if path.exists():
            path.chmod(0o700)
            return None
        with path.open('xb') as out:
            out.write(content)
        path.chmod(0o700)
        return path

    def stage(self):
        verify()
        release = self.base / ('release-' + uuid.uuid4().hex)
        release.mkdir()
        try:
            wheel, = BUNDLE.glob('koios_sentinel-*.whl')
            subprocess.run([sys.executable, '-m', 'venv', release / 'venv'], check=True)
            subprocess.run([release / 'venv/bin/python', '-m', 'pip', '--isolated', 'install',
                            '--no-index', '--no-deps', wheel], check=True)
            shutil.copy2(BUNDLE / 'koios-service', release)
            shutil.copytree(BUNDLE / 'systemd', release / 'systemd')
            for path in (release / 'systemd').rglob('*'):
                if path.is_file():
                    path.write_text(path.read_text().replace('%h/.local/share/koios-sentinel/',
                                                            '%h/.local/share/koios-sentinel/managed/current/'))
            subprocess.run([release / 'venv/bin/koios-sentinel', '--version'], check=True)
            (release / '.managed').touch()
            return release
        except BaseException:
            shutil.rmtree(release)
            raise

    def activate(self, release, old):
        links = self.links(release)
        existing = self.links(old) if old else {}
        if old and (existing.items() ^ links.items()) - {(self.units / MANUAL, self.active / 'systemd' / MANUAL)}:
            raise ValueError('Unit layout changed. Remove the old installation before installing this release.')
        created = []
        removed = {}
        try:
            for path in existing.keys() - links.keys():
                if path.is_symlink():
                    self.ctl('stop', MANUAL)
                    path.unlink()
                    removed[path] = existing[path]
            for path, source in links.items():
                if not path.is_symlink():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.symlink_to(source)
                    created.append(path)
            shortcut = self.add_shortcut()
            if shortcut:
                created.append(shortcut)
            switch(self.active, release)
            self.ctl('daemon-reload')
            self.ctl('start', *TIMERS)
            self.ctl('restart', DESKTOP)
            if old:
                switch(self.previous, old)
        except BaseException:
            if old:
                switch(self.active, old)
            else:
                try:
                    self.ctl('stop', *TIMERS)
                except (OSError, subprocess.SubprocessError):
                    pass
                self.active.unlink(missing_ok=True)
            for path in created:
                path.unlink(missing_ok=True)
            for path, source in removed.items():
                path.symlink_to(source)
            self.ctl('daemon-reload')
            if old:
                self.ctl('restart', DESKTOP)
            raise

    def run(self, command):
        self.base.mkdir(parents=True, exist_ok=True)
        with (self.base / 'install.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            old = self.release(self.active)
            previous = self.release(self.previous)
            if command == 'install':
                self.state.mkdir(parents=True, exist_ok=True)
                release = self.stage()
                try:
                    self.activate(release, old)
                except BaseException:
                    if self.release(self.active) != release:
                        shutil.rmtree(release)
                    raise
                if previous and previous != old:
                    shutil.rmtree(previous)
            elif command == 'rollback':
                if not old or not previous:
                    raise ValueError('No previous managed release')
                self.activate(previous, old)
            elif old:
                links = self.links(old)
                self.ctl('stop', *TIMERS)
                if self.units / MANUAL in links:
                    self.ctl('stop', MANUAL)
                self.ctl('stop', DESKTOP, *(unit.replace('.timer', '.service') for unit in TIMERS))
                shortcut, content = self.shortcut()
                if not shortcut.is_symlink() and shortcut.is_file() and shortcut.read_bytes() == content:
                    shortcut.unlink()
                for path in links:
                    path.unlink(missing_ok=True)
                for link in (self.active, self.previous):
                    link.unlink(missing_ok=True)
                self.ctl('daemon-reload')
                for path in {old, previous} - {None}:
                    shutil.rmtree(path)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['install', 'rollback', 'remove'])
    parser.add_argument('--offline-home', type=Path, help='stage in an isolated home without calling systemd')
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('Run as the desktop user')
    os.umask(0o077)
    home = (args.offline_home or Path.home()).resolve()
    if args.offline_home and home == Path.home().resolve():
        parser.error('Offline staging requires a separate home')
    Install(home, args.offline_home is not None).run(args.operation)
