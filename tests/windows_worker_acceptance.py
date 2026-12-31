"""Exercise the worker process with an isolated profile and a fake Defender command."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

repo = Path(__file__).resolve().parents[1]
native = sys.platform == 'win32'
with tempfile.TemporaryDirectory(prefix='koios worker ') as folder:
    root = Path(folder)
    with zipfile.ZipFile(repo / 'dist/koios-windows-amd64.zip') as bundle:
        bundle.extractall(root)
    worker = root / 'koios-service.exe'
    if not native:
        # Explicit file build exercises the Windows entry point with host OS semantics.
        worker = root / 'host-worker'
        subprocess.run(['go', 'build', '-o', worker, 'main_windows.go'], cwd=repo / 'service', check=True)
    program = root / 'program files'
    fixture = program / 'Windows Defender/MpCmdRun.exe'
    fixture.parent.mkdir(parents=True)
    subprocess.run(['go', 'build', '-o', fixture, 'testdata/defender_fixture.go'],
                   cwd=repo / 'service', check=True)
    profile = root / 'user profile'
    downloads = profile / 'Downloads'
    temp = root / 'temporary files'
    downloads.mkdir(parents=True)
    temp.mkdir()
    local = root / 'local'
    state = local / 'Koios Sentinel/state'
    reports = state / 'reports'
    env = dict(os.environ, USERPROFILE=str(profile), HOME=str(profile), LOCALAPPDATA=str(local),
               ProgramFiles=str(program), TMP=str(temp), TEMP=str(temp), TMPDIR=str(temp))
    if native:
        # Avoid a second case-insensitive ProgramFiles entry in the Windows environment.
        env['PROGRAMFILES'] = env.pop('ProgramFiles')
    env.pop('KOIOS_TEST_STARTED', None)

    def invoke(operation):
        subprocess.run([worker, operation], env=env, cwd=root, check=True, timeout=90)

    def events():
        return {p.stem: json.loads(p.read_bytes()) for p in reports.glob('*.json')}

    invoke('stop')
    invoke('scan')
    assert (state / 'stopped').is_file() and not events()
    invoke('resume')
    invoke('scan')
    first = events()
    assert len(first) == 3, 'Expected two attempts for the failed scope and one ambiguous result'
    assert sorted((Path(e['scope'][0]), e['attempt'], e['exit_code'], e['severity'])
                  for e in first.values()) == sorted([
        (downloads, 1, 5, 'warning'), (downloads, 2, 5, 'urgent'), (temp, 1, 2, 'urgent')])
    marker = root / 'scan-started'
    with subprocess.Popen([worker, 'scan'], env=dict(env, KOIOS_TEST_STARTED=str(marker)), cwd=root) as proc:
        try:
            deadline = time.monotonic() + 25
            while not marker.exists():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('Worker did not reach the blocking fixture')
                time.sleep(.05)
            invoke('stop')
            assert proc.wait(timeout=8) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
    invoke('scan')
    final = events()
    assert len(final) == 4 and not list(reports.glob('pending-*'))
    interrupted, = final.keys() - first.keys()
    assert final[interrupted]['errors'] == ['Scan interrupted']
    assert final[interrupted]['attempt'] == 1
    subprocess.run([sys.executable, '-I', '-S', '-c', """
import sys
sys.path.insert(0, '.')
from pathlib import Path
from koios_sentinel.defender import ingest
from koios_sentinel.store import Store
state = Path('local/Koios Sentinel/state')
store = Store(state)
assert ingest(store, state / 'reports')['imported'] == 4
assert ingest(store, state / 'reports')['duplicates'] == 4
"""], cwd=root, check=True, timeout=20)
    print(('Packaged Windows' if native else 'Host-built') + ' worker passed retry, stop, resume and import checks')
