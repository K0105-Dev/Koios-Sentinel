"""Local incident correlation with immutable per-observation reports."""
from datetime import datetime, timedelta
import json
from pathlib import Path
import re

from .events import new_report, finish_report
from .scanner import utcnow
from .system_snapshot import command

KINDS = ('discovery', 'connection', 'timeout', 'unexpected_exit', 'failed_service', 'permission_denied')
NETWORK = ('discovery', 'connection', 'timeout')


def evidence(sysroot=Path('/sys'), proc=Path('/proc')):
    facts = {'network': None, 'memory_pressure': None}
    try:
        links = [p for p in (sysroot / 'class/net').iterdir() if p.name != 'lo']
        states = [(p / 'operstate').read_text().strip() for p in links]
        if 'up' in states:
            facts['network'] = 'link_up'
        elif states and all(s in ('down', 'lowerlayerdown', 'notpresent') for s in states):
            facts['network'] = 'links_down'
    except OSError:
        pass
    try:
        fields = {line.split(':')[0]: int(line.split()[1]) for line in (proc / 'meminfo').read_text().splitlines()}
        total, free = fields['MemTotal'], fields['MemAvailable']
        if 0 <= free <= total and total > 0:
            facts['memory_pressure'] = free < total / 10
    except (OSError, ValueError, KeyError, IndexError):
        pass
    return facts


def correlation(app, kind, dependency, facts):
    if kind in NETWORK and facts['network'] == 'links_down':
        return ['network', 'links_down'], 'All observed links are down. A wider outage is possible.'
    if kind in NETWORK and dependency:
        return ['dependency', dependency], 'Failures may share a dependency. The cause is unconfirmed.'
    if kind == 'permission_denied':
        return [app, kind, dependency], 'Access was denied. Review permissions before changing settings.'
    if kind == 'unexpected_exit' and facts['memory_pressure']:
        return ['exit', 'memory_pressure'], 'Low available memory coincided with the exit. Causation is unconfirmed.'
    return [app, kind, dependency], 'Evidence is limited to this application and failure type.'


class Incidents:
    def __init__(self, store, probe=evidence, clock=utcnow):
        self.store, self.probe, self.clock = store, probe, clock
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS incident_events (
                    report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
                    incident TEXT NOT NULL, grouping TEXT NOT NULL, observed TEXT NOT NULL,
                    app TEXT NOT NULL, source_id TEXT UNIQUE);
                CREATE INDEX IF NOT EXISTS incident_group ON incident_events(grouping, observed);
                CREATE INDEX IF NOT EXISTS incident_members ON incident_events(incident, observed);
            ''')

    def record(self, app, kind, dependency=None, source_id=None):
        if kind not in KINDS or not app or any(not isinstance(v, str) or not v.isprintable()
                or not v.strip() or len(v) > 256 for v in (app, dependency) if v is not None):
            raise ValueError('Invalid incident type, application or dependency')
        if self.store.setting('emergency_stop', False):
            raise ValueError('Emergency stop is active')
        facts = self.probe()
        group, explanation = correlation(app, kind, dependency, facts)
        grouping = json.dumps(group)
        report = new_report('incident', [app], 'checks')
        report.update(application=app, symptom=kind, dependency=dependency, evidence=facts)
        report['coverage'].update(discovered=len(facts), checked=sum(v is not None for v in facts.values()))
        report['skipped'] = [dict(path=k, reason='Evidence unavailable') for k,v in facts.items() if v is None]
        report['limitations'] = ['No DNS query, firewall decision or crash dump was collected. No repair was attempted.']
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if source_id and db.execute('SELECT 1 FROM incident_events WHERE source_id=?', (source_id,)).fetchone():
                return None
            now = self.clock()
            cutoff = (datetime.fromisoformat(now) - timedelta(minutes=10)).isoformat()
            prior = db.execute('''SELECT incident FROM incident_events WHERE grouping=? AND observed BETWEEN ? AND ?
                ORDER BY observed DESC, rowid DESC LIMIT 1''', (grouping, cutoff, now)).fetchone()
            incident = prior[0] if prior else report['id']
            apps = {row[0] for row in db.execute('SELECT DISTINCT app FROM incident_events WHERE incident=?', (incident,))}
            apps.add(app)
            report.update(incident_id=incident, affected_apps=sorted(apps))
            report['findings'].append(dict(kind=kind, summary=kind.replace('_', ' ').capitalize() + '. ' + explanation))
            if not prior:
                report['severity'] = 'urgent'
            finish_report(report)
            self.store.insert_report(db, report)
            db.execute('INSERT INTO incident_events VALUES (?,?,?,?,?,?)',
                       (report['id'], incident, grouping, now, app, source_id))
        self.store.prune()
        return report

    def poll(self, runner=command):
        if self.store.setting('emergency_stop', False):
            raise ValueError('Emergency stop is active')
        result = runner(['systemctl', '--user', 'list-units', '--failed', '--type=service', '--output=json', '--no-pager'])
        if not result['ok']:
            raise ValueError('Failed-service list unavailable')
        units = json.loads(result['text'])
        if not isinstance(units, list):
            raise ValueError('Unrecognized service list')
        reports, missing = [], 0
        for item in units[:100]:
            unit = item.get('unit') if isinstance(item, dict) else None
            if not isinstance(unit, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,240}\.service', unit):
                missing += 1
                continue
            if unit.startswith('koios-sentinel'):
                continue
            details = runner(['systemctl', '--user', 'show', unit, '--property=InvocationID,ActiveState'])
            fields = dict(line.split('=', 1) for line in details['text'].splitlines() if '=' in line)
            identity = fields.get('InvocationID', '')
            if not details['ok'] or fields.get('ActiveState') != 'failed' or not re.fullmatch('[a-f0-9]{32}', identity):
                missing += 1
                continue
            report = self.record(unit, 'failed_service', source_id=unit + '/' + identity)
            if report:
                reports.append(report['id'])
        return {'reports': reports, 'unverified': missing + max(0, len(units)-100)}
