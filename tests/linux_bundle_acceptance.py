"""Exercise the built installer in a separate home without touching systemd."""
import json
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile

repo = Path(__file__).resolve().parents[1]
archive = repo / 'dist' / ('koios-linux-' + platform.machine() + '.tar.gz')
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    with tarfile.open(archive) as bundle:
        bundle.extractall(root, filter='data')
    home = root / 'isolated home'
    installer = root / 'koios-linux/install.py'
    def run(operation, expected=True):
        result = subprocess.run([sys.executable, installer, operation, '--offline-home', home],
                                capture_output=True, text=True, timeout=90)
        if (result.returncode == 0) != expected:
            raise RuntimeError(result.stderr)
        return result.stderr
    worker = home / '.local/bin/koios-sentinel'
    state = home / '.local/state/koios-sentinel'
    base = home / '.local/share/koios-sentinel/managed'
    current = base / 'current'
    unit = home / '.config/systemd/user/koios-sentinel.timer'
    run('install')
    shortcut = home / 'Desktop/Koios Sentinel.desktop'
    assert shortcut.stat().st_mode & 0o100
    assert f'Exec="{worker}" open-dashboard' in shortcut.read_text()
    assert 'token=' not in shortcut.read_text()
    subprocess.run(['desktop-file-validate', shortcut], check=True)
    manual = unit.with_name('koios-sentinel-manual.service')
    assert manual.is_file() and 'RefuseManualStart=yes' in unit.with_suffix('.service').read_text()
    original = current.resolve(strict=True)
    # Simulate the older unit layout before exercising upgrade and rollback.
    manual.unlink()
    (original / 'systemd' / manual.name).unlink()
    assert unit.is_file() and worker.is_file()
    assert (current / 'koios-service').is_file()
    subprocess.run([worker, '--state-dir', state, 'stop'], check=True)
    run('install')
    assert manual.is_file()
    updated = current.resolve(strict=True)
    assert updated != original and (base / 'previous').resolve() == original
    run('rollback')
    assert current.resolve(strict=True) == original and not manual.is_symlink()
    status = json.loads(subprocess.check_output([worker, '--state-dir', state, 'status']))
    assert status['emergency_stop'] and not status['cloud_review_enabled']
    unit.unlink()
    unit.write_text('unrelated content')
    assert 'Existing file' in run('remove', False)
    assert unit.read_text() == 'unrelated content'
    unit.unlink()
    run('remove')
    assert not shortcut.exists()
    assert not worker.is_symlink() and not original.exists() and not updated.exists()
    assert (state / 'sentinel.sqlite3').is_file()
    (installer.parent / 'koios-service').write_bytes(b'corrupt')
    assert 'checksum mismatch' in run('install', False)
    assert not current.exists()
    print('Offline bundle lifecycle, preserved state, foreign file protection and corruption checks passed')
