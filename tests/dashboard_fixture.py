"""Isolated UI fixture server. Never opens the user's actual state database."""
from pathlib import Path
from datetime import datetime, timezone
import tempfile
from koios_sentinel.dashboard import DashboardServer
from koios_sentinel.policy import Policy
from koios_sentinel.jobs import Jobs
from koios_sentinel.review import ReviewQueue
from koios_sentinel.integrity import Integrity
from koios_sentinel.wazuh import Wazuh
from koios_sentinel.system_snapshot import SystemReview, CHECKS, observed
from koios_sentinel.events import new_report, finish_report
import json
from koios_sentinel.store import Store

with tempfile.TemporaryDirectory(prefix='koios-ui-test-') as temp:
    store = Store(Path(temp))
    stamp = datetime.now(timezone.utc).isoformat()
    store.save({
        'schema_version': 1, 'id': 'fixture-scan', 'event_type': 'scan',
        'started_at': stamp, 'finished_at': stamp, 'job': 'daily_scan', 'invocation': 'fixture-run',
        'duration_seconds': 60, 'service_usage': {'cpu_usec': 2500000, 'memory_peak_bytes': None},
        'status': 'incomplete', 'severity': 'urgent', 'scope': ['/fixture/downloads'],
        'files_discovered': 3, 'files_scanned': 2, 'exit_code': 1,
        'signature': {'version': 'fixture', 'age_hours': 12.0, 'stale': False},
        'findings': [{'path': '/fixture/private-client.txt', 'signature': '<img src=x onerror=alert(1)>'}],
        'skipped': [{'path': '/fixture/unreadable.txt', 'reason': 'Permission denied'}],
        'errors': []})
    ReviewQueue(store).import_response('fixture-scan', json.dumps({
        'report_id': 'fixture-scan', 'risk': 'unknown', 'summary': 'Coverage is incomplete.',
        'evidence': ['One path was skipped.'], 'uncertainty': 'Cannot verify skipped contents.',
        'next_step': 'inspect_local_report'}))
    source = Path(temp) / 'integrity-scope'
    source.mkdir()
    config = source / 'private-integrity.txt'
    config.write_text('initial setting')
    integrity = Integrity(store)
    baseline = integrity.capture([source])
    integrity.accept(baseline['id'], baseline['fingerprint'])
    config.write_text('changed setting')
    integrity.check(baseline['id'])
    alerts = Path(temp) / 'alerts.json'
    alerts.write_text(json.dumps({'id': 'fixture-rootcheck', 'timestamp': '2026-12-30T00:00:00+00:00',
        'agent': {'id': '001'}, 'rule': {'level': 7, 'description': '<img src=x onerror=alert(1)>', 'groups': ['rootcheck']},
        'full_log': 'Fixture-only rootcheck evidence'}) + '\n')
    Wazuh(store).ingest(alerts)
    class FixtureCollector:
        changed = False
        def collect(self):
            report = new_report('system_snapshot', CHECKS, 'checks')
            report['coverage'].update(discovered=5, checked=5)
            report['observations'] = {name: observed({'fixture': self.changed if name == 'startup' else False},
                limitations=['Fixture evidence only'], missing=['Fixture scope is limited']) for name in CHECKS}
            report['skipped'] = [{'path': name, 'reason': 'Fixture scope is limited'} for name in CHECKS]
            return finish_report(report)
    collector = FixtureCollector()
    monthly = SystemReview(store, collector)
    baseline = monthly.capture()
    monthly.accept(baseline['id'], baseline['fingerprint'], accept_missing=True)
    collector.changed = True
    monthly.check(baseline['id'])
    from koios_sentinel.inventory import collect
    packages = 'Listing...\n' + ''.join(f'package-{i}/now 1 amd64 [installed,upgradable to: 2]\n' for i in range(28))
    packages += 'local-only/now 3 amd64 [installed,local]'
    def inventory_runner(argv):
        if argv[0].endswith('clamscan'):
            return dict(ok=True, text='ClamAV 1.4.7/123/Tue Jan 02 00:00:00 2024')
        if argv[0].endswith('dpkg-query'):
            return dict(ok=True, text='unfinished\t1\tinstall ok unpacked')
        return dict(ok=argv[0] == 'apt', text=packages)
    collect(store, inventory_runner, Path(temp) / 'no-marker')
    health = new_report('health', ['temperature','battery','drives','applications'], 'checks')
    health['coverage'].update(discovered=4, checked=3)
    health['skipped'].append(dict(path='drives', reason='SMART unavailable'))
    health['readings'] = dict(temperature={'sensor': dict(celsius=55, critical_celsius=90, delta=3, prior_samples=5)},
        battery={'BAT0': dict(capacity_vs_design_pct=82, cycles=None)}, drives={},
        applications={'sample-app': dict(cpu_pct=12, rss_bytes=1048576, read_bytes=None, write_bytes=0),
                      'large-app': dict(cpu_pct=1, rss_bytes=2097152, read_bytes=1024, write_bytes=None)})
    store.save(finish_report(health))
    from koios_sentinel.incidents import Incidents
    incidents = Incidents(store, lambda: dict(network='link_up', memory_pressure=False))
    incidents.record('Fixture printer', 'discovery', 'Shared device')
    incidents.record('Fixture sharing', 'timeout', 'Shared device')
    from koios_sentinel.watchdog import watcher_progress
    watcher_progress(store, baseline['id'], 60, 'polling')
    weekly = Jobs(store, power=lambda: 'battery')
    weekly.configure([source])
    weekly.run()
    from koios_sentinel.maintenance import configure
    configure(weekly, ['fixture-package'])
    Policy(store).control('maintenance_mode', True)
    with DashboardServer(store, port=18765, token='fixture-session') as server:
        server.serve_forever()
