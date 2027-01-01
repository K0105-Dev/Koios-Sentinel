"""Build a local, offline-installable Linux bundle from this checkout."""
from pathlib import Path
import hashlib
import platform
import shutil
import subprocess
import sys
import tempfile

repo = Path(__file__).resolve().parents[2]
dest = repo / 'dist'
dest.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
    bundle = Path(tmp) / 'koios-linux'
    bundle.mkdir()
    subprocess.run(['go', 'build', '-trimpath', '-o', bundle / 'koios-service', '.'],
                   cwd=repo / 'service', check=True)
    source = Path(tmp) / 'source'
    shutil.copytree(repo / 'src', source / 'src', ignore=shutil.ignore_patterns('*.egg-info', '__pycache__'))
    for name in ('pyproject.toml', 'README.md'):
        shutil.copy2(repo / name, source)
    subprocess.run([sys.executable, '-m', 'pip', 'wheel', '--disable-pip-version-check',
                    '--no-deps', '--wheel-dir', bundle, source], check=True)
    shutil.copyfile(Path(__file__).with_name('install.py'), bundle / 'install.py')
    shutil.copyfile(Path(__file__).with_name('org.koios.sentinel.policy'), bundle / 'org.koios.sentinel.policy')
    shutil.copytree(repo / 'systemd', bundle / 'systemd')
    files = sorted(p for p in bundle.rglob('*') if p.is_file())
    with (bundle / 'SHA256SUMS').open('w') as sums:
        for path in files:
            with path.open('rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            sums.write(f'{digest}  {path.relative_to(bundle)}\n')
    print(shutil.make_archive(str(dest / ('koios-linux-' + platform.machine())), 'gztar', tmp, bundle.name))
