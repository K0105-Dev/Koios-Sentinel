"""Local incident correlation with immutable per-observation reports."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re

from .events import new_report, finish_report
from .scanner import utcnow
from .printing import queue_status
from .system_snapshot import command

KINDS = ('discovery', 'connection', 'timeout', 'unexpected_exit', 'failed_service', 'permission_denied')
NETWORK = ('discovery', 'connection', 'timeout')


def evidence(sysroot=Path('/sys'), proc=Path('/proc'), resolver=Path('/etc/resolv.conf'), runner=command):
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
    facts.update(resolver_configured=None, ipv4_default_route=None, discovery_service=None)
    try:
        with resolver.open() as stream:
            text = stream.read(65537)
        if len(text) <= 65536:
            entries = [line.split() for line in text.splitlines() if line.split()[:1] == ['nameserver']]
            facts['resolver_configured'] = any(ipaddress.ip_address(row[1]) for row in entries)
    except (OSError, ValueError, IndexError):
        pass
    try:
        routes = (proc / 'net/route').read_text().splitlines()
        if routes and routes[0].split()[:2] == ['Iface', 'Destination']:
            facts['ipv4_default_route'] = any(
                row[1] == '00000000' and row[7] == '00000000' and int(row[3], 16) & 1
                for row in (line.split() for line in routes[1:]))
    except (OSError, IndexError, ValueError):
        pass
    result = runner(['/usr/bin/systemctl', 'show', 'avahi-daemon.service', '--property=LoadState,ActiveState'])
    fields = dict(line.split('=', 1) for line in result['text'].splitlines() if '=' in line)
    if result['ok'] and fields.get('LoadState') == 'loaded' and fields.get('ActiveState') in ('active', 'inactive', 'failed'):
        facts['discovery_service'] = fields['ActiveState']
    return facts


def peer_evidence(dependency, runner=command, hosts=Path('/etc/hosts')):
    """Check static mappings only. Never submit the alias to a resolver."""
    if not dependency or '%' in dependency:
        return {}
    try:
        peer = ipaddress.ip_address(dependency)
    except ValueError:
        pass
    else:
        return outbound_blocks({peer}, runner)
    name = dependency.removesuffix('.').lower()
    if not dependency.isascii() or len(name) > 253 or not all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in name.split('.')):
        return {}
    peers = set()
    try:
        with hosts.open('rb') as stream:
            data = stream.read(1048577)
        if len(data) > 1048576 or b'\x00' in data:
            return {'hosts_addresses': None}
        for line in data.splitlines():
            fields = line.partition(b'#')[0].lower().split()
            if any(alias.removesuffix(b'.') == name.encode('ascii') for alias in fields[1:]):
                peers.add(ipaddress.ip_address(fields[0].decode('ascii')))
    except (OSError, ValueError):
        return {'hosts_addresses': None}
    facts = {'hosts_addresses': len(peers)}
    if peers:
        facts.update(outbound_blocks(peers, runner))
    return facts


def apparmor_denials(pid, started, finished, runner=command):
    """Count matching kernel denials without retaining process IDs or audit text."""
    if started > finished:
        return None
    since = max(started, finished - 600_000_000)
    result = runner(['/usr/bin/journalctl', '-k', f'--since=@{since // 1000000}',
                     '--grep=apparmor="DENIED"', '--output=json', '--output-fields=MESSAGE',
                     '--no-pager', '-n', '256'])
    if not result['ok'] or not result['text'].strip():
        return None
    matches = 0
    for line in result['text'].splitlines():
        try:
            row = json.loads(line)
            if not since <= int(row['__REALTIME_TIMESTAMP']) <= finished:
                continue
            message = row['MESSAGE']
            if not isinstance(message, str):
                return None
            # Ignore quoted names, paths and other values containing field-like text.
            parts = message.split('"')
            if len(parts) % 2 == 0:
                return None
            outside = '""'.join(parts[::2])
            ids = re.findall(r'(?:^| )pid=([0-9]+)(?= |$)', outside)
            denied = any((part == 'apparmor=' or part.endswith(' apparmor=')) and parts[index + 1] == 'DENIED'
                         for index, part in enumerate(parts[:-1]) if index % 2 == 0)
            if ids == [str(pid)] and denied:
                matches += 1
        except (KeyError, ValueError, TypeError):
            return None
    return matches


def outbound_blocks(peers, runner):
    """Match literal peers locally without passing user input to journalctl."""
    result = runner(['/usr/bin/journalctl', '-k', '--since=-10min', '--grep=^\\[UFW BLOCK\\]',
                     '--output=json', '--output-fields=MESSAGE', '--no-pager', '-n', '256'])
    unavailable = {'ufw_outbound': None}
    if not result['ok'] or not result['text'].strip():
        return unavailable
    matches = 0
    endpoints = Counter()
    for line in result['text'].splitlines():
        try:
            message = json.loads(line)['MESSAGE']
            if not isinstance(message, str) or not message.startswith('[UFW BLOCK] '):
                return unavailable
            # Ignore embedded original headers in ICMP errors.
            header = message.split(' [', 1)[0]
            fields = {}
            for part in header.split():
                key, separator, value = part.partition('=')
                if separator and key in ('IN', 'OUT', 'DST', 'PROTO', 'DPT'):
                    if key in fields:
                        return unavailable
                    fields[key] = value
            destination = ipaddress.ip_address(fields['DST'])
            if not fields['IN'] and fields['OUT'] and destination in peers:
                matches += 1
                protocol, port = fields.get('PROTO'), fields.get('DPT', '')
                if (protocol in ('TCP', 'UDP') and re.fullmatch('[0-9]{1,5}', port)
                        and 1 <= int(port) <= 65535):
                    endpoints[str(destination), protocol, int(port)] += 1
        except (KeyError, TypeError, ValueError):
            return unavailable
    facts = {'ufw_outbound': matches}
    if endpoints:
        facts['ufw_endpoints'] = [
            dict(peer=peer, protocol=protocol, port=port, blocks=count)
            for (peer, protocol, port), count in sorted(endpoints.items())]
    return facts


BLOCK_NOTE = 'Recent UFW logs show outbound blocks to a matching address. The sending application is unknown.'


SERVICE_RESULTS = {
    'oom-kill': 'The service manager reported an out-of-memory kill. Check service memory limits and device pressure.',
    'timeout': 'A service operation timed out. This alone does not establish a network outage.',
    'watchdog': 'The service missed its watchdog deadline.',
    'signal': 'A process terminated on a signal.',
    'core-dump': 'A process terminated with a core dump. Crash contents were not read.',
    'exit-code': 'A service command exited unsuccessfully.',
    'start-limit-hit': 'The service reached its start rate limit. Review earlier failures before restarting.',
    'resources': 'The service manager could not obtain required resources.',
    'protocol': 'The service did not follow its startup protocol.',
}


def service_evidence(fields):
    result = fields.get('Result')
    facts = {'service_result': result if result in SERVICE_RESULTS else None}
    code, status = fields.get('ExecMainCode'), fields.get('ExecMainStatus', '')
    if re.fullmatch('[0-9]{1,3}', status) and 0 < int(status) <= 255:
        if code == '1' and result == 'exit-code':
            facts['main_exit_status'] = int(status)
        elif code in ('2', '3') and result in ('signal', 'core-dump', 'oom-kill'):
            facts['main_signal'] = int(status)
    return facts


RESOLVER_NOTE = ('No matching hosts entry or nameserver in /etc/resolv.conf. '
                 'Check name resolution settings. Other discovery methods may still work.')


def missing_name_sources(facts):
    return facts.get('hosts_addresses') == 0 and facts.get('resolver_configured') is False


def correlation(app, kind, dependency, facts):
    if kind == 'failed_service' and facts.get('service_result') in SERVICE_RESULTS:
        result = facts['service_result']
        if result == 'oom-kill' and facts.get('memory_pressure'):
            return ['exit', 'memory_pressure'], SERVICE_RESULTS[result] + ' Available system memory is also low.'
        return [app, kind, result], SERVICE_RESULTS[result]
    if facts.get('print_queue') == 'no_configured_queues':
        return ['printing', 'no_queues'], 'The local print scheduler has no configured queues.'
    if facts.get('print_queue') == 'rejecting_jobs':
        return ['printing', 'rejecting', dependency], 'The matching local print queue is rejecting jobs.'
    if kind in NETWORK and facts['network'] == 'links_down':
        return ['network', 'links_down'], 'All observed links are down. A wider outage is possible.'
    if kind == 'discovery' and facts.get('discovery_service') == 'failed':
        return ['service', 'avahi'], 'The local mDNS discovery service failed. Devices using other discovery methods may be unaffected.'
    if kind in NETWORK and facts.get('ufw_outbound'):
        return ['ufw', dependency], BLOCK_NOTE
    if kind in NETWORK and missing_name_sources(facts):
        return ['name_configuration', dependency], RESOLVER_NOTE
    if kind in NETWORK and dependency:
        return ['dependency', dependency], 'Failures may share a dependency. The cause is unconfirmed.'
    if facts.get('launch_denied'):
        return [app, 'launch_denied'], 'The operating system denied launch. The application did not start.'
    if kind == 'permission_denied' and facts.get('main_exit_status'):
        return [app, kind, dependency], 'The application returned a code mapped to an access denial. Check its output before changing permissions.'
    if kind == 'permission_denied':
        return [app, kind, dependency], 'Access was denied. Review permissions before changing settings.'
    if kind == 'unexpected_exit' and facts['memory_pressure']:
        return ['exit', 'memory_pressure'], 'Low available memory coincided with the exit. Causation is unconfirmed.'
    return [app, kind, dependency], 'Evidence is limited to this application and failure type.'


def outcome_steps(symptom):
    steps = ['waited']
    if symptom in NETWORK:
        steps.extend(['checked_connection', 'reconnected_idle'])
    if symptom == 'discovery':
        steps.append('refreshed_discovery')
    return steps


class Incidents:
    def __init__(self, store, probe=evidence, clock=utcnow):
        self.store, self.probe, self.clock = store, probe, clock
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS incident_events (
                    report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
                    incident TEXT NOT NULL, grouping TEXT NOT NULL, observed TEXT NOT NULL,
                    app TEXT NOT NULL, source_id TEXT UNIQUE);
                CREATE TABLE IF NOT EXISTS discovery_runs (
                    incident TEXT NOT NULL, host TEXT NOT NULL,
                    report TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                    state TEXT NOT NULL, attempts INTEGER NOT NULL, updated TEXT NOT NULL,
                    PRIMARY KEY(incident, host));
                CREATE TABLE IF NOT EXISTS incident_outcomes (
                    incident TEXT NOT NULL, context TEXT NOT NULL,
                    report TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                    step TEXT NOT NULL, result TEXT NOT NULL, recorded TEXT NOT NULL,
                    PRIMARY KEY(incident, context));
                CREATE INDEX IF NOT EXISTS incident_group ON incident_events(grouping, observed);
                CREATE INDEX IF NOT EXISTS incident_members ON incident_events(incident, observed);
            ''')

    @staticmethod
    def _context(db, report):
        # Rechecks can have different readings. Match the original failure.
        row = db.execute("""SELECT grouping, observed FROM incident_events JOIN reports
            ON reports.id=incident_events.report WHERE incident=? AND app=? AND grouping!='recheck'
            AND json_extract(body,'$.symptom')=? AND json_extract(body,'$.dependency') IS ?
            ORDER BY observed, incident_events.rowid LIMIT 1""",
            (report['incident_id'], report['application'], report['symptom'], report['dependency'])).fetchone()
        if not row:
            raise ValueError('Original incident evidence is unavailable')
        return json.dumps([report['application'], report['symptom'], report['dependency'], row[0]]), row[1]

    def outcome(self, identifier, step, result):
        """Store an owner observation separately from immutable diagnostic evidence."""
        from .policy import Policy
        policy = Policy(self.store)
        if result not in ('worked', 'failed'):
            raise ValueError('Choose whether the original operation worked')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT body FROM reports WHERE id=?', (identifier,)).fetchone()
            report = json.loads(row[0]) if row else None
            if not report or report['event_type'] != 'incident' or step not in outcome_steps(report['symptom']):
                raise ValueError('Choose a supported step for this incident')
            context, _ = self._context(db, report)
            db.execute("""INSERT INTO incident_outcomes VALUES (?,?,?,?,?,?)
                ON CONFLICT(incident,context) DO UPDATE SET report=excluded.report,
                step=excluded.step,result=excluded.result,recorded=excluded.recorded""",
                (report['incident_id'], context, identifier, step, result, self.clock()))
            policy._audit(db, 'incident_outcome', details=dict(report_id=identifier, step=step, result=result))
        return self.history(report)

    def history(self, report):
        with self.store.connect() as db:
            try:
                context, observed = self._context(db, report)
            except ValueError:
                return None
            current = db.execute("""SELECT step,result,recorded FROM incident_outcomes
                WHERE incident=? AND context=?""", (report['incident_id'], context)).fetchone()
            prior = db.execute("""SELECT step, sum(result='worked'), count(*) FROM incident_outcomes
                WHERE context=? AND incident!=? AND recorded < ? GROUP BY step ORDER BY step""",
                (context, report['incident_id'], observed)).fetchall()
        return dict(steps=outcome_steps(report['symptom']),
                    current=dict(step=current[0], result=current[1], recorded=current[2]) if current else None,
                    prior=[dict(step=step, worked=worked, total=count) for step, worked, count in prior])

    def record(self, app, kind, dependency=None, source_id=None, service_fields=None, *, exit_status=None,
               allow_refresh=False, launch_denied=False, process_window=None):
        if kind not in KINDS or not app or any(not isinstance(v, str) or not v.isprintable()
                or not v.strip() or len(v) > 256 for v in (app, dependency) if v is not None):
            raise ValueError('Invalid incident type, application or dependency')
        if self.store.setting('emergency_stop', False):
            raise ValueError('Emergency stop is active')
        if source_id:
            with self.store.connect() as db:
                if db.execute('SELECT 1 FROM incident_events WHERE source_id=?', (source_id,)).fetchone():
                    return None
        facts = dict(self.probe())
        if launch_denied:
            facts['launch_denied'] = True
        if process_window:
            facts['apparmor_denials'] = apparmor_denials(*process_window)
        if kind in NETWORK and exit_status is not None:
            facts['mapped_network_exit'] = True
        if kind in NETWORK and (app != 'Printing' or exit_status is not None):
            facts.update(peer_evidence(dependency))
        elif app == 'Printing' and kind == 'discovery':
            facts['print_queue'] = queue_status(dependency)
        if kind == 'failed_service' and service_fields is not None:
            facts['service_state'] = 'failed' if 'journal_time' not in service_fields else 'failed_at_event'
            if 'journal_time' in service_fields:
                facts['failure_time'] = service_fields['journal_time']
            facts.update(service_evidence(service_fields))
        if exit_status is not None:
            if exit_status < 0:
                facts['main_signal'] = -exit_status
            else:
                facts['main_exit_status'] = exit_status
        group, explanation = correlation(app, kind, dependency, facts)
        if kind == 'timeout' and exit_status is not None:
            explanation = 'Repeated application timeouts within ten minutes. ' + explanation
        if kind == 'unexpected_exit' and exit_status is not None:
            explanation = (f'Process terminated by signal {-exit_status}. ' if exit_status < 0 else
                           f'Process returned exit code {exit_status}. This may be an expected result. ') + explanation
        grouping = json.dumps(group)
        report = self._observation(app, kind, dependency, facts)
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
            if facts.get('apparmor_denials'):
                report['findings'].append(dict(kind='apparmor', summary='AppArmor logged a denial for the watched process. Its connection to the failure is unconfirmed.'))
            if not prior:
                report['severity'] = 'urgent'
            finish_report(report)
            self.store.insert_report(db, report)
            db.execute('INSERT INTO incident_events VALUES (?,?,?,?,?,?)',
                       (report['id'], incident, grouping, now, app, source_id))
        if kind == 'discovery' and (exit_status is None or allow_refresh):
            from .discovery import refresh
            refresh(self.store, report)
        self.store.prune()
        return report

    @staticmethod
    def _observation(app, kind, dependency, facts):
        report = new_report('incident', [app], 'checks')
        report.update(application=app, symptom=kind, dependency=dependency, evidence=facts)
        report['coverage'].update(discovered=len(facts), checked=sum(v is not None for v in facts.values()))
        report['skipped'] = [dict(path=k, reason='Evidence unavailable') for k,v in facts.items() if v is None]
        report['limitations'] = ['A configured resolver or route does not establish reachability. These readings exclude any separate owner-enabled discovery lookup. No crash dump was collected.']
        if 'apparmor_denials' in facts:
            report['limitations'].append('Only the direct process and the latest 256 visible AppArmor denials in its final ten minutes are checked. Missing or delayed logs can hide denials.')
        if facts.get('mapped_network_exit'):
            report['limitations'].append('The symptom comes from a configured exit code. Other failures may return the same code. The dependency is a peer label, not a local queue name.')
        if 'failure_time' in facts:
            report['limitations'].append('The journal recorded an earlier failure. The service may have recovered. Other readings reflect diagnostic time.')
        if 'hosts_addresses' in facts:
            report['limitations'].append('Only /etc/hosts was checked for this name. A missing entry does not indicate a DNS failure. Firewall counts include all matching addresses.')
        if 'ufw_outbound' in facts:
            report['limitations'].append('Only the latest 256 visible UFW block records from the last ten minutes are checked. A zero count cannot rule out a firewall block.')
        if 'print_queue' in facts:
            report['limitations'].append('The alias is matched against local CUPS queue names. Queue acceptance cannot verify printer reachability or successful printing. No job was submitted.')
        return report

    def recheck(self, identifier, runner=command):
        """Repeat observations without extending the failure grouping window."""
        if self.store.setting('emergency_stop', False):
            raise ValueError('Emergency stop is active')
        previous = self.store.get(identifier)
        if not previous or previous['event_type'] != 'incident':
            raise ValueError('Choose a local incident report')
        app = previous['application']
        facts = dict(self.probe())
        if previous['evidence'].get('mapped_network_exit'):
            facts['mapped_network_exit'] = True
        if previous['symptom'] in NETWORK and (app != 'Printing' or facts.get('mapped_network_exit')):
            facts.update(peer_evidence(previous['dependency'], runner))
        elif app == 'Printing' and previous['symptom'] == 'discovery':
            facts['print_queue'] = queue_status(previous['dependency'])
        if previous['symptom'] == 'failed_service' and re.fullmatch(
                r'[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,240}\.service', app):
            result = runner(['/usr/bin/systemctl', '--user', 'show', app,
                             '--property=LoadState,ActiveState,Result,ExecMainCode,ExecMainStatus'])
            fields = dict(line.split('=', 1) for line in result['text'].splitlines() if '=' in line)
            state = fields.get('ActiveState')
            facts['service_state'] = None
            if result['ok'] and fields.get('LoadState') == 'loaded' and state in (
                    'active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading'):
                facts['service_state'] = state
                if state == 'failed':
                    facts.update(service_evidence(fields))
        report = self._observation(app, previous['symptom'], previous['dependency'], facts)
        if facts.get('print_queue') in ('no_configured_queues', 'rejecting_jobs', 'no_matching_queue'):
            report['findings'].append(dict(kind='printing', summary='No matching local queue accepting jobs was found.'))
        if facts.get('service_state') == 'failed':
            report['findings'].append(dict(kind='failed_service', summary='The user service is still failed.'))
        elif facts.get('network') == 'links_down':
            report['findings'].append(dict(kind='links_down', summary='All observed network links are down.'))
        if facts.get('ufw_outbound'):
            report['findings'].append(dict(kind='firewall', summary=BLOCK_NOTE))
        if missing_name_sources(facts):
            report['findings'].append(dict(kind='resolution', summary=RESOLVER_NOTE))
        before = previous['evidence']
        changes = {k: before[k] for k in facts if k in before and facts[k] != before[k]}
        report.update(incident_id=previous['incident_id'], recheck_of=identifier, previous_values=changes)
        report['limitations'].append('This recheck cannot confirm whether the original operation now works.')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM settings WHERE key='emergency_stop' AND value!='false'").fetchone():
                raise ValueError('Emergency stop is active')
            if not db.execute('SELECT 1 FROM incident_events WHERE report=?', (identifier,)).fetchone():
                raise ValueError('Incident is no longer available')
            report['affected_apps'] = [row[0] for row in db.execute(
                'SELECT DISTINCT app FROM incident_events WHERE incident=? ORDER BY app', (report['incident_id'],))]
            finish_report(report)
            self.store.insert_report(db, report)
            db.execute('INSERT INTO incident_events VALUES (?,?,?,?,?,NULL)',
                       (report['id'], report['incident_id'], 'recheck', self.clock(), app))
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
            details = runner(['systemctl', '--user', 'show', unit, '--property=InvocationID,ActiveState,Result,ExecMainCode,ExecMainStatus'])
            fields = dict(line.split('=', 1) for line in details['text'].splitlines() if '=' in line)
            identity = fields.get('InvocationID', '')
            if not details['ok'] or fields.get('ActiveState') != 'failed' or not re.fullmatch('[a-f0-9]{32}', identity):
                missing += 1
                continue
            report = self.record(unit, 'failed_service', source_id=unit + '/' + identity, service_fields=fields)
            if report:
                reports.append(report['id'])
        return {'reports': reports, 'unverified': missing + max(0, len(units)-100)}

    def recent_failures(self, runner=command):
        """Catch failures cleared between polls using only manager metadata."""
        if self.store.setting('emergency_stop', False):
            raise ValueError('Emergency stop is active')
        result = runner(['journalctl', '--user', '--boot', '--since=-10min', '--lines=101',
                         '--no-pager', '--output=json',
                         '--output-fields=USER_UNIT,USER_INVOCATION_ID,UNIT_RESULT',
                         '_EXE=/usr/lib/systemd/systemd',
                         'MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c'])
        if not result['ok']:
            return dict(reports=[], unverified=1)
        lines = result['text'].splitlines()
        reports = []
        missing = max(0, len(lines) - 100)
        for line in lines[-100:]:
            try:
                entry = json.loads(line)
                unit = entry['USER_UNIT']
                identity = entry['USER_INVOCATION_ID']
                reason = entry['UNIT_RESULT']
                timestamp = entry['__REALTIME_TIMESTAMP']
                if not (re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,240}\.service', unit)
                        and re.fullmatch('[a-f0-9]{32}', identity)
                        and re.fullmatch('[0-9]{16}', timestamp)
                        and reason in SERVICE_RESULTS):
                    raise ValueError
            except (TypeError, KeyError, ValueError):
                missing += 1
                continue
            if unit.startswith('koios-sentinel'):
                continue
            event_time = datetime.fromtimestamp(int(timestamp) / 1_000_000, tz=timezone.utc)
            report = self.record(unit, 'failed_service', source_id=unit + '/' + identity,
                                 service_fields=dict(Result=reason, journal_time=event_time.isoformat()))
            if report:
                reports.append(report['id'])
        return dict(reports=reports, unverified=missing)
