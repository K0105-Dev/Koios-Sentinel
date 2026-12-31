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
from dashboard import DashboardServer, Store, ingest, deliver
from unittest.mock import patch
import subprocess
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
        with patch('dashboard.subprocess.run') as run, patch('dashboard.webbrowser.open', return_value=True) as browser:
            run.return_value = subprocess.CompletedProcess([], 0, stdout=b'approve')
            assert deliver(server)['state'] == 'failed'
            assert get('alerts')[0]['last_error'] == 'invalid_popup_response'
            with store.connect() as db:
                db.execute("UPDATE alerts SET due_at = created_at")
            run.return_value.stdout = b'snooze'
            assert deliver(server)['state'] == 'snoozed'
            assert deliver(server) is None
            browser.assert_not_called()
            with store.connect() as db:
                db.execute("UPDATE alerts SET due_at = created_at")
            run.return_value.stdout = b'details'
            result = deliver(server)
            assert result['state'] == 'viewed'
            browser.assert_called_once_with(server.launch_url + '&report=' + result['report_id'])
            payload = run.call_args.kwargs['input'].decode()
            assert 'private-client' not in payload and server.token not in payload
            assert 'exit code 2' in payload and 'scan error is possible' in payload
            assert Path(run.call_args.args[0][-1]).is_file()
        assert 'private-client' not in json.dumps(reports)
        assert all(r['status'] != 'completed' for r in reports)
        assert get('jobs')['jobs'] == []
        assert get('reports/' + reports[0]['id'])['scope'] == ['private-client']
        assert not get('status')['emergency_stop']
        (state / 'stopped').touch()
        assert get('status')['emergency_stop']
        request = Request(server.origin + '/api/devices/export', data=json.dumps({'alias':'Desk-2'}).encode(),
                          headers={'Authorization':'Bearer ' + server.token, 'Content-Type':'application/json'})
        checkin = json.load(urlopen(request, timeout=5))
        assert checkin['emergency_stop'] and checkin['outstanding'] == 3
        assert checkin['scan_status'] in ('failed', 'incomplete')
        assert 'private-client' not in json.dumps(checkin)
        assert get('devices') == []
        assert urlopen(server.origin, timeout=5).status == 200
    finally:
        server.shutdown()
        thread.join()
print('Windows ZIP viewer imported three Go fixtures, three reviews and one alert')
"""], check=True, cwd=root)
