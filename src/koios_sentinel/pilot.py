"""Local observation evidence. Reporting never changes policy."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re


def daily_context(scanner, scopes):
    """Identify our daily service independently of its command-line arguments."""
    invocation = os.environ.get('INVOCATION_ID', '')
    expected = {str(Path.home() / 'Downloads'), '/tmp', '/var/tmp'}
    if scanner != 'clamscan' or set(scopes) != expected or not re.fullmatch('[a-f0-9]{32}', invocation):
        return None
    try:
        for line in Path('/proc/self/cgroup').read_text().splitlines():
            if line.startswith('0::/') and line.endswith('/koios-sentinel.service'):
                return invocation, Path('/sys/fs/cgroup') / line[4:]
    except OSError:
        pass
    return None


def annotate(report, context):
    if not context:
        return
    invocation, group = context
    report.update(job='daily_scan', invocation=invocation)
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


def pilot(store, today=None):
    today = today or datetime.now().date()
    first = today - timedelta(days=6)
    days = {(first + timedelta(days=i)).isoformat(): [] for i in range(7)}
    runs = {}
    with store.connect() as db:
        for (body,) in db.execute("""SELECT body FROM reports
                WHERE started_at >= ? AND json_extract(body, '$.job')='daily_scan'
                ORDER BY started_at, rowid""", ((first - timedelta(days=1)).isoformat(),)):
            r = json.loads(body)
            if r['event_type'] != 'scan' or not r.get('invocation'):
                continue
            day = datetime.fromisoformat(r['started_at']).astimezone().date().isoformat()
            run = runs.setdefault(r['invocation'], {'day': day, 'attempts': []})
            run['attempts'].append({
                'id': r['id'], 'status': r['status'], 'checked': r['files_scanned'],
                'discovered': r['files_discovered'], 'gaps': len(r['skipped']),
                'errors': len(r['errors']), 'findings': len(r['findings']),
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
    return {'days': days, 'observed_days': len(observed),
            'without_usable_scan': [day for day in days if day not in observed],
            'mode': 'observation', 'catch_up_verification': 'requires separate evidence'}
