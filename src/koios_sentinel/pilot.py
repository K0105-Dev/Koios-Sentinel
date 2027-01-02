"""Local observation evidence. Reporting never changes policy."""
from collections import Counter
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re


def timer_invocation(unit):
    """Require both the service cgroup and its matching systemd timer trigger."""
    if os.environ.get('TRIGGER_UNIT') != unit + '.timer':
        return None
    if not re.fullmatch(r'[1-9][0-9]{0,19}', os.environ.get('TRIGGER_TIMER_REALTIME_USEC', '')):
        return None
    invocation = os.environ.get('INVOCATION_ID', '')
    if not re.fullmatch('[a-f0-9]{32}', invocation):
        return None
    try:
        for line in Path('/proc/self/cgroup').read_text().splitlines():
            if line.startswith('0::/') and line.endswith('/' + unit + '.service'):
                return invocation, Path('/sys/fs/cgroup') / line[4:]
    except OSError:
        pass
    return None


def daily_context(scanner, scopes):
    expected = {str(Path.home() / 'Downloads'), '/tmp', '/var/tmp'}
    if scanner == 'clamscan' and set(scopes) == expected:
        return timer_invocation('koios-sentinel')
    return None


def annotate(report, context):
    if not context:
        return
    invocation, group = context
    report.update(job='daily_scan', invocation=invocation, trigger='timer')
    metrics = {'cpu_usec': None, 'memory_peak_bytes': None}
    try:
        cpu = dict(line.split() for line in (group / 'cpu.stat').read_text().splitlines())
        metrics['cpu_usec'] = int(cpu['usage_usec'])
    except (OSError, ValueError, KeyError):
        pass
    try:
        metrics['memory_peak_bytes'] = int((group / 'memory.peak').read_text())
    except (OSError, ValueError):
        pass
    report['service_usage'] = metrics


def finding_labels(store, report_id):
    with store.connect() as db:
        return {number: dict(label=label, revision=revision) for number, label, revision in db.execute(
            'SELECT finding,label,revision FROM finding_labels WHERE report_id=?', (report_id,))}


def label_finding(policy, report_id, finding, label, revision):
    """Record a local assessment without altering scanner evidence or alert delivery."""
    if (not isinstance(report_id, str) or type(finding) is not int or not 1 <= finding <= 10**9
            or type(revision) is not int or revision < 0
            or label not in ('possible_false_alarm', 'concern', 'unreviewed')):
        raise ValueError('Choose a scan finding and a supported label')
    with policy.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("""SELECT json_array_length(body, '$.findings') FROM reports
            WHERE id=? AND json_extract(body, '$.event_type')='scan'""", (report_id,)).fetchone()
        if not row or not row[0] or finding > row[0]:
            raise ValueError('Scan finding unavailable')
        previous = db.execute('SELECT revision FROM finding_labels WHERE report_id=? AND finding=?',
                              (report_id, finding)).fetchone()
        if revision != (previous[0] if previous else 0):
            raise ValueError('This label changed. Reopen the report before editing.')
        db.execute('INSERT OR REPLACE INTO finding_labels VALUES (?,?,?,?)',
                   (report_id, finding, label, revision + 1))
        policy._audit(db, 'finding_label', details=dict(report_id=report_id, finding=finding, label=label))
    return dict(label=label, revision=revision + 1)


def catch_up_evidence(store):
    """Keep the isolated acceptance check distinct from live service availability."""
    with store.connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit'").fetchone():
            return None
        row = db.execute("""SELECT time,details FROM audit WHERE event='isolated_manager_catch_up'
                            ORDER BY sequence DESC LIMIT 1""").fetchone()
    if not row:
        return None
    try:
        evidence = json.loads(row[1])
        started = datetime.fromisoformat(evidence['started'])
        if (started.tzinfo is None or not 0 < evidence['missed'] < evidence['restarted'] <= started.timestamp()
                or evidence['managers'] != 3 or evidence['reports'] != 1 or evidence['checked'] != 1
                or evidence['duplicate'] is not False):
            return None
        return dict(recorded_at=row[0], started_at=started.isoformat(), missed=evidence['missed'],
                    delay_seconds=round(started.timestamp() - evidence['restarted'], 2))
    except (ValueError, TypeError, KeyError, OverflowError):
        return None


def gap_label(reason):
    """Only fixed labels can enter pilot summaries. OS errors may include paths."""
    if reason == 'Heuristics.Limits.Exceeded.MaxFileSize':
        return 'File size limit'
    if reason == 'Heuristics.Limits.Exceeded.MaxScanTime':
        return 'Scan time limit'
    if reason.startswith('Heuristics.Limits.'):
        return 'Other scanner limits'
    if reason.startswith('Heuristics.Encrypted.'):
        return 'Encrypted'
    if reason.startswith(('[Errno 13]', '[Errno 1]')):
        return 'Access denied'
    if reason.startswith(('symlink excluded', 'special file excluded', 'Excluded mount', 'unsupported ')):
        return 'Excluded or unsupported'
    if reason.startswith(('no scan result', 'scanner did not complete', 'enumeration stopped')):
        return 'Missing results'
    return 'Other'


def pilot(store, today=None):
    today = today or datetime.now().date()
    first = today - timedelta(days=6)
    days = {(first + timedelta(days=i)).isoformat(): [] for i in range(7)}
    runs = {}
    with store.connect() as db:
        for body, possible, concerns in db.execute("""SELECT body,
                (SELECT count(*) FROM finding_labels WHERE report_id=reports.id AND label='possible_false_alarm'),
                (SELECT count(*) FROM finding_labels WHERE report_id=reports.id AND label='concern')
                FROM reports
                WHERE started_at >= ? AND json_extract(body, '$.job')='daily_scan'
                ORDER BY started_at, rowid""", ((first - timedelta(days=1)).isoformat(),)):
            r = json.loads(body)
            if r['event_type'] != 'scan' or not r.get('invocation'):
                continue
            day = datetime.fromisoformat(r['started_at']).astimezone().date().isoformat()
            run = runs.setdefault(r['invocation'], {'day': day, 'attempts': []})
            run['attempts'].append({
                'timer_confirmed': r.get('trigger') == 'timer',
                'id': r['id'], 'status': r['status'], 'checked': r['files_scanned'],
                'discovered': r['files_discovered'], 'gaps': len(r['skipped']),
                'gap_counts': dict(Counter(gap_label(item['reason']) for item in r['skipped']).most_common()),
                'errors': len(r['errors']), 'findings': len(r['findings']),
                'possible_false_alarms': possible, 'concerns': concerns,
                'unreviewed': len(r['findings']) - possible - concerns,
                'signature_age_hours': r['signature']['age_hours'],
                'duration_seconds': r['duration_seconds'], 'usage': r.get('service_usage'),
                'deferred': bool(r.get('deferred_reason'))})
    for run in runs.values():
        if run['day'] in days:
            days[run['day']].append(run['attempts'])
    observed = []
    for day, groups in days.items():
        if any(group[-1]['status'] in ('completed', 'incomplete') and
               group[-1]['checked'] > 0 and not group[-1]['deferred'] for group in groups):
            observed.append(day)
    totals = {key: sum(attempt[key] for groups in days.values() for group in groups for attempt in group)
              for key in ('findings', 'possible_false_alarms', 'concerns', 'unreviewed')}
    from .pilot_drill import evidence
    return {'days': days, 'recovery': evidence(store), 'observed_days': len(observed), 'finding_totals': totals,
            'without_usable_scan': [day for day in days if day not in observed],
            'mode': 'observation', 'catch_up_verification': catch_up_evidence(store)}


def daily_service(runner):
    """Sample local systemd state without using it as coverage evidence."""
    fields = ('Id,LoadState,ActiveState,SubState,MainPID,ExecMainStartTimestamp,'
              'MemoryCurrent,CPUUsageNSec,NextElapseUSecRealtime')
    result = runner(['/usr/bin/systemctl', '--user', 'show', '--timestamp=unix',
                     '--property=' + fields, 'koios-sentinel.service', 'koios-sentinel.timer'], timeout=3)
    if not result['ok']:
        return None
    units = {}
    for block in result['text'].strip().split('\n\n'):
        values = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        if values.get('LoadState') == 'loaded':
            units[values.get('Id')] = values
    service = units.get('koios-sentinel.service', {})
    timer = units.get('koios-sentinel.timer', {})
    if not units:
        return None

    def timestamp(value):
        if not re.fullmatch(r'@[0-9]{1,11}', value or ''):
            return None
        try:
            return datetime.fromtimestamp(int(value[1:])).astimezone().isoformat()
        except (OverflowError, OSError, ValueError):
            return None

    def metric(name):
        raw = service.get(name, '')
        return int(raw) if re.fullmatch('[0-9]{1,19}', raw) else None

    running = (service.get('ActiveState') in ('activating', 'active')
               and service.get('SubState') in ('start', 'running') and bool(metric('MainPID')))
    state = 'running' if running else {'inactive': 'idle', 'failed': 'failed',
             'deactivating': 'stopping'}.get(service.get('ActiveState'), 'unknown')
    if service.get('SubState') == 'auto-restart':
        state = 'retry pending'
    timer_state = timer.get('ActiveState')
    return dict(state=state, timer=timer_state if timer_state in ('active', 'inactive', 'failed') else 'unknown',
                next_due=timestamp(timer.get('NextElapseUSecRealtime')) if timer_state == 'active' else None,
                started=timestamp(service.get('ExecMainStartTimestamp')) if running else None,
                memory_bytes=metric('MemoryCurrent') if running else None,
                cpu_nsec=metric('CPUUsageNSec') if running else None)


def pilot_status(store):
    from .system_snapshot import command
    summary = pilot(store)
    if store.directory == Path.home() / '.local/state/koios-sentinel':
        summary['service'] = daily_service(command)
    return summary
