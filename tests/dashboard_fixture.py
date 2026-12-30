"""Isolated UI fixture server. Never opens the user's actual state database."""
from pathlib import Path
import tempfile
from koios_sentinel.dashboard import DashboardServer
from koios_sentinel.policy import Policy
from koios_sentinel.store import Store

with tempfile.TemporaryDirectory(prefix='koios-ui-test-') as temp:
    store = Store(Path(temp))
    store.save({
        'schema_version': 1, 'id': 'fixture-scan', 'event_type': 'scan',
        'started_at': '2026-12-29T12:00:00+00:00', 'finished_at': '2026-12-29T12:01:00+00:00',
        'status': 'incomplete', 'severity': 'urgent', 'scope': ['/fixture/downloads'],
        'files_discovered': 3, 'files_scanned': 2, 'exit_code': 1,
        'signature': {'version': 'fixture', 'age_hours': 12.0, 'stale': False},
        'findings': [{'path': '/fixture/private-client.txt', 'signature': '<img src=x onerror=alert(1)>'}],
        'skipped': [{'path': '/fixture/unreadable.txt', 'reason': 'Permission denied'}],
        'errors': []})
    Policy(store).control('maintenance_mode', True)
    with DashboardServer(store, port=18765, token='fixture-session') as server:
        server.serve_forever()
