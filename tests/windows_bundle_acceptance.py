"""Check Go-to-dashboard compatibility using only files from the Windows ZIP."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

repo = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    with zipfile.ZipFile(repo / 'dist/koios-windows-amd64.zip') as archive:
        archive.extractall(root)
    reports = root / 'state/reports'
    subprocess.run(['go', 'test', '-count=1', '-run', '^TestExportFixtures$', './internal/defender'],
                   cwd=repo / 'service', env=dict(os.environ, KOIOS_FIXTURE_DIR=str(reports)), check=True)
    subprocess.run([sys.executable, '-I', '-S', '-c', """
import sys
sys.path.insert(0, '.')
from dashboard import DashboardServer, Store, ingest
from pathlib import Path
import json
from threading import Thread
from urllib.request import Request, urlopen

state = Path('state')
store = Store(state)
assert ingest(store, state / 'reports')['imported'] == 3
assert ingest(store, state / 'reports')['duplicates'] == 3
with DashboardServer(store, 0, defender_state=state) as server:
    thread = Thread(target=server.serve_forever)
    thread.start()
    def get(endpoint):
        request = Request(server.origin + '/api/' + endpoint, headers={'Authorization':'Bearer ' + server.token})
        return json.load(urlopen(request, timeout=5))
    try:
        reports = get('reports')
        assert len(reports) == 3 and len(get('reviews')) == 3
        known = [r for r in reports if r["signature_age_hours"] is not None]
        assert len(known) == 1 and known[0]["signature_stale"] and 48 < known[0]["signature_age_hours"] < 50
        assert len(get('alerts')) == 1
        assert 'private-client' not in json.dumps(reports)
        assert all(r['status'] != 'completed' for r in reports)
        assert get('jobs')['jobs'] == []
        assert get('reports/' + reports[0]['id'])['scope'] == ['private-client']
        assert not get('status')['emergency_stop']
        (state / 'stopped').touch()
        assert get('status')['emergency_stop']
        assert urlopen(server.origin, timeout=5).status == 200
    finally:
        server.shutdown()
        thread.join()
print('Windows ZIP viewer imported three Go fixtures, three reviews and one alert')
"""], check=True, cwd=root)
