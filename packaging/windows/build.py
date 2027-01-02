"""Cross-build the observation worker and package the per-user task installer."""
import hashlib
import os
from pathlib import Path
import subprocess
import zipfile

repo = Path(__file__).resolve().parents[2]
dest = repo / 'dist/windows'
dest.mkdir(parents=True, exist_ok=True)
exe = dest / 'koios-service.exe'
subprocess.run(['go', 'build', '-trimpath', '-o', exe, '.'], cwd=repo / 'service',
               env=dict(os.environ, GOOS='windows', GOARCH='amd64', CGO_ENABLED='0'), check=True)
archive = dest.parent / 'koios-windows-amd64.zip'
with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as bundle:
    bundle.write(exe, exe.name)
    bundle.writestr(exe.name + '.sha256', hashlib.sha256(exe.read_bytes()).hexdigest())
    bundle.write(Path(__file__).with_name('verify.py'), 'verify.py')
    bundle.write(Path(__file__).with_name('install.ps1'), 'install.ps1')
    bundle.write(Path(__file__).with_name('dashboard.py'), 'dashboard.py')
    bundle.write(Path(__file__).with_name('popup.py'), 'popup.py')
    bundle.write(Path(__file__).with_name('schedule.ps1'), 'schedule.ps1')
    bundle.write(Path(__file__).with_name('scan.ps1'), 'scan.ps1')
    source = repo / 'src/koios_sentinel'
    for name in ('__init__', 'alerts', 'dashboard', 'defender', 'devices', 'policy', 'review', 'scanner', 'scan_control', 'store'):
        bundle.write(source / (name + '.py'), 'koios_sentinel/' + name + '.py')
    for file in (source / 'web').rglob('*'):
        if file.is_file():
            bundle.write(file, file.relative_to(source.parent))
    viewer = [name for name in bundle.namelist() if name.startswith('koios_sentinel/')
              or name in ('dashboard.py', 'popup.py', 'scan.ps1', 'schedule.ps1')]
    bundle.writestr('viewer.sha256', ''.join(
        f'{hashlib.sha256(bundle.read(name)).hexdigest()}  {name}\n' for name in sorted(viewer)))
print(archive)
