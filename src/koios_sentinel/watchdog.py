"""Independent sampling of user service activity. Never restart or signal workers."""
import re
import subprocess
import time

from .events import new_report, finish_report

UNITS = {'koios-sentinel.service': 'Daily scan',
         'koios-sentinel-health.service': 'Device health',
         'koios-sentinel-inventory.service': 'Software inventory',
         'koios-sentinel-jobs.service': 'Weekly scan',
         'koios-sentinel-review.service': 'Cloud review'}
STALL_SECONDS = 300


def sample(unit):
    result = subprocess.run(['systemctl', '--user', 'show', unit,
                             '--property=LoadState,ActiveState,SubState,InvocationID,CPUUsageNSec,Result'],
                            capture_output=True, text=True, timeout=5, check=False)
    fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if fields.get('LoadState') == 'not-found':
        return {'state': 'uninstalled'}
    if result.returncode or fields.get('LoadState') != 'loaded':
        raise ValueError('Cannot inspect service')
    state = fields['ActiveState']
    if state == 'inactive':
        return {'state': 'idle'}
    if state == 'activating' and fields.get('SubState') == 'auto-restart':
        return {'state': 'retry_pending'}
    invocation = fields['InvocationID']
    if not re.fullmatch('[a-f0-9]{32}', invocation):
        raise ValueError('Missing invocation identity')
    if state == 'failed':
        return {'state': 'failed', 'invocation': invocation}
    if state not in ('activating', 'active', 'deactivating'):
        raise ValueError('Unknown service state')
    cpu = int(fields['CPUUsageNSec'])
    if not 0 <= cpu < 2**63:
        raise ValueError('CPU accounting unavailable')
    return {'state': 'running', 'invocation': invocation, 'cpu': cpu}


def check(store, probe=sample, clock=time.monotonic):
    results = {}
    with store.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS watchdog (
            unit TEXT PRIMARY KEY, invocation TEXT, cpu INTEGER, changed REAL,
            sampled REAL, alerted INTEGER)''')
    for unit, label in UNITS.items():
        try:
            current = probe(unit)
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
            current = {'state': 'unavailable'}
        state = current['state']
        results[label] = state
        if state in ('idle', 'uninstalled', 'retry_pending', 'unavailable'):
            # Break the CPU sample chain but keep per-invocation alert deduplication.
            with store.connect() as db:
                db.execute('UPDATE watchdog SET cpu=NULL WHERE unit=? AND cpu IS NOT NULL', (unit,))
            continue
        invocation, cpu = current['invocation'], current.get('cpu')
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = clock()
            prior = db.execute('SELECT invocation,cpu,changed,sampled,alerted FROM watchdog WHERE unit=?',
                               (unit,)).fetchone()
            same = prior and prior[0] == invocation
            alerted = prior[4] if same else 0
            # Require consecutive observations. A gap in monitoring cannot prove a stall.
            unchanged = same and prior[1] == cpu and 0 <= now - prior[3] <= 150
            changed = prior[2] if unchanged else now
            if state == 'running' and now - changed >= STALL_SECONDS:
                state = results[label] = 'suspected_stall'
            if state in ('failed', 'suspected_stall') and not alerted:
                report = new_report('watchdog', [label], 'checks')
                report['coverage'].update(discovered=1, checked=1)
                report['severity'] = 'urgent'
                reason = ('service failed' if state == 'failed' else
                          'no CPU activity for five minutes. The worker may be waiting for I/O')
                report['findings'].append({'kind': state, 'summary': label + ' — ' + reason})
                store.insert_report(db, finish_report(report))
                alerted = 1
            db.execute('INSERT OR REPLACE INTO watchdog VALUES (?,?,?,?,?,?)',
                       (unit, invocation, cpu, changed, now, alerted))
    from .vault import recover_pending
    for move in recover_pending(store, limit=4):
        results['File move ' + move['id']] = move['phase']
    for watcher in watcher_status(store, notify=True):
        results['File integrity ' + watcher['baseline_id']] = watcher['state']
    store.set_setting('watchdog_status', results)
    return results


def watcher_progress(store, identifier, interval, state):
    """Record progress independently of whether the file comparison changed."""
    with store.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS integrity_progress (
            baseline TEXT PRIMARY KEY, interval_seconds INTEGER NOT NULL, state TEXT NOT NULL,
            updated REAL NOT NULL, alerted INTEGER NOT NULL)''')
        db.execute('INSERT OR REPLACE INTO integrity_progress VALUES (?,?,?,?,0)',
                   (identifier, interval, state, time.time()))


def watcher_status(store, notify=False, now=None):
    from datetime import datetime, timezone
    results = []
    with store.connect() as db:
        if notify:
            db.execute('BEGIN IMMEDIATE')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='integrity_progress'").fetchone():
            return results
        paused = db.execute("SELECT 1 FROM settings WHERE key='emergency_stop' AND value!='false'").fetchone()
        now = time.time() if now is None else now
        for identifier, interval, state, updated, alerted in db.execute(
                'SELECT * FROM integrity_progress ORDER BY baseline').fetchall():
            if state not in ('stopped', 'failed'):
                if paused:
                    state = 'paused'
                elif now < updated:
                    state = 'unavailable'
                elif now - updated > interval + STALL_SECONDS:
                    state = 'suspected_stall'
                elif state == 'paused':
                    state = 'resuming'
            if notify and state in ('failed', 'suspected_stall') and not alerted:
                report = new_report('watchdog', ['File integrity watcher'], 'checks')
                report['baseline_id'] = identifier
                report['coverage'].update(discovered=1, checked=1)
                report['severity'] = 'urgent'
                reason = ('Watcher exited with an error.' if state == 'failed' else
                          'No recent integrity check. The watcher may be stopped or a comparison may be taking longer than expected.')
                report['findings'].append(dict(kind=state, summary=reason))
                store.insert_report(db, finish_report(report))
                db.execute('UPDATE integrity_progress SET alerted=1 WHERE baseline=?', (identifier,))
            results.append(dict(baseline_id=identifier, state=state, interval_seconds=interval,
                                updated=datetime.fromtimestamp(updated, timezone.utc).isoformat()))
    return results
