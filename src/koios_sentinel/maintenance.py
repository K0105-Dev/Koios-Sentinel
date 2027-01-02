"""Read-only weekly update planning and system-wide session idle checks."""
from datetime import datetime, timedelta
import json
import re
import time

from .policy import Policy
from .system_snapshot import command
from .updates import PACKAGE, NoUpgrade, apt_preview, flatpak_preview
from .inventory import flatpak_details

PART = r'[A-Za-z0-9_][A-Za-z0-9_.-]*'
FLATPAK = re.compile(rf'flatpak:(user|system):((?:app|runtime)/{PART}/{PART}/{PART})')


def weekly_flatpak(jobs, name):
    installation, ref = FLATPAK.fullmatch(name).groups()
    store = jobs.store
    if store.setting('flatpak_checks', False) is not True:
        raise ValueError('Flatpak remote checks are disabled')
    with store.connect() as db:
        latest = db.execute("""SELECT started_at, body FROM reports
            WHERE json_extract(body,'$.event_type')='inventory'
            ORDER BY started_at DESC, rowid DESC LIMIT 1""").fetchone()
    if not latest or not timedelta(0) <= (datetime.fromisoformat(jobs.clock()) -
                                         datetime.fromisoformat(latest[0])) <= timedelta(hours=48):
        raise ValueError('A recent inventory is required')
    report = json.loads(latest[1])
    _, app, arch, branch = ref.split('/')
    rows = [r for r in report['packages'].get('flatpak', [])
            if (r['installation'], r['name'], r.get('arch'), r['branch']) == (installation, app, arch, branch)]
    if len(rows) != 1 or not report.get('flatpak_checked', {}).get(installation):
        raise ValueError('Flatpak update status unavailable')
    row, = rows
    if row['state'] == 'flatpak_no_offer':
        local = flatpak_details(store, command)(row)
        if local and local[0] == ref:
            return None
        raise ValueError('Installed Flatpak changed')
    return flatpak_preview(store, report['id'], installation, ref)


def idle_reason(runner=command, monotonic=time.monotonic):
    result = runner(['/usr/bin/loginctl', 'list-sessions', '--json=short', '--no-pager'])
    unknown = 'idle_evidence_unavailable'
    if not result['ok']:
        return unknown
    try:
        sessions = json.loads(result['text'])
        if not isinstance(sessions, list) or len(sessions) > 32:
            return unknown
        checked = 0
        for row in sessions:
            if not isinstance(row, dict):
                return unknown
            if row.get('class') in ('manager', 'manager-early'):
                continue
            identifier = row.get('session')
            if not isinstance(identifier, str) or not re.fullmatch('[a-zA-Z0-9]{1,32}', identifier):
                return unknown
            if row.get('idle') is False:
                return 'session_active'
            if row.get('idle') is not True:
                return unknown
            info = runner(['/usr/bin/loginctl', 'show-session', identifier,
                           '--property=IdleHint,IdleSinceHintMonotonic'], timeout=3)
            if not info['ok']:
                return unknown
            fields = dict(line.split('=', 1) for line in info['text'].splitlines())
            since = int(fields['IdleSinceHintMonotonic'])
            now = int(monotonic() * 1_000_000)
            if since <= 0 or since > now or fields.get('IdleHint') != 'yes':
                return unknown
            if now - since < 600_000_000:
                return 'recent_activity'
            checked += 1
        return None if checked else unknown
    except (KeyError, TypeError, ValueError):
        return unknown


def configure(jobs, packages):
    names = list(dict.fromkeys(packages))
    if not 1 <= len(names) <= 10 or any(len(name) > 256 or not (
            re.fullmatch(PACKAGE, name) or FLATPAK.fullmatch(name)) for name in names):
        raise ValueError('Choose one to ten Debian names or flatpak:user:app/ID/ARCH/BRANCH references')
    from .jobs import exclusive
    try:
        with exclusive(jobs.store.directory / 'jobs.lock'), jobs.store.connect() as db:
            db.execute("""INSERT OR REPLACE INTO scheduled_jobs VALUES
                ('weekly_update_plan',1,?,?,'due',NULL,?)""", (json.dumps(names), jobs.clock(), jobs.clock()))
            Policy._audit(db, 'update_planning_enabled', details={'packages': names})
    except BlockingIOError as exc:
        raise ValueError('A scheduled worker is active') from exc
    return jobs.status()


def disable(jobs):
    with jobs.store.connect() as db:
        db.execute("UPDATE scheduled_jobs SET enabled=0,updated_at=? WHERE name='weekly_update_plan'", (jobs.clock(),))
        Policy._audit(db, 'update_planning_disabled')
    return jobs.status()


def plan(jobs, job, idle=None, simulate=apt_preview):
    """Called with the jobs lock. An interrupted pass never advances the due date."""
    idle = idle or idle_reason
    if job['next_due'] > jobs.clock():
        return dict(state='not_due', next_due=job['next_due'])
    controls = jobs.policy.scan_controls()

    def gate():
        if jobs.cancel_requested:
            return 'worker_stopping'
        with jobs.store.connect() as db:
            enabled = db.execute("SELECT enabled FROM scheduled_jobs WHERE name='weekly_update_plan'").fetchone()
        if not enabled or not enabled[0]:
            return 'disabled'
        return controls() or jobs.resources() or idle()

    results = []
    for name in job['scopes']:
        reason = gate()
        if reason:
            break
        try:
            action = weekly_flatpak(jobs, name) if FLATPAK.fullmatch(name) else simulate(name)
            if action is None:
                results.append(dict(package=name, state='no_inventory_offer'))
            else:
                results.append(dict(package=name, state='review_required', preview=jobs.policy.preview(action)))
        except NoUpgrade:
            results.append(dict(package=name, state='no_cached_offer'))
        except (OSError, ValueError):
            results.append(dict(package=name, state='unverified'))
    else:
        reason = gate()
    with jobs.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        reason = reason or controls()
        now = jobs.clock()
        if reason:
            db.execute("""UPDATE scheduled_jobs SET state='deferred',reason=?,updated_at=?
                          WHERE name='weekly_update_plan' AND enabled=1""", (reason, now))
            return dict(state='deferred', reason=reason)
        stamp = datetime.fromisoformat(now)
        due = (stamp.replace(hour=0, minute=0, second=0, microsecond=0)
               + timedelta(days=7 - stamp.weekday())).isoformat()
        state = 'incomplete' if any(r['state'] == 'unverified' for r in results) else 'completed'
        changed = db.execute("""UPDATE scheduled_jobs SET state=?,reason=NULL,next_due=?,updated_at=?
            WHERE name='weekly_update_plan' AND enabled=1""", (state, due, now)).rowcount
        if not changed:
            return dict(state='disabled')
        Policy._audit(db, 'weekly_update_plan', details=dict(state=state, results=results))
    return dict(state=state, next_due=due, packages=len(results))


def latest_plan(store):
    with store.connect() as db:
        row = db.execute("""SELECT sequence,time,event,details FROM audit
            WHERE event IN ('weekly_update_plan','update_planning_enabled','update_planning_disabled')
            ORDER BY sequence DESC LIMIT 1""").fetchone()
    if not row or row[2] != 'weekly_update_plan':
        return None
    return dict(sequence=str(row[0]), recorded=row[1], **json.loads(row[3]))


def queue_plan(policy, sequence, package, fingerprint):
    """Recheck the selected package and reject replaced schedules or changed plans."""
    controls = policy.scan_controls()

    def guard():
        current = latest_plan(policy.store)
        return controls() or not current or current['sequence'] != sequence

    current = latest_plan(policy.store)
    if not current or current['sequence'] != sequence or controls():
        raise ValueError('Weekly plan unavailable or paused. Refresh before queueing.')
    selected = next((item for item in current['results'] if item['package'] == package
                     and item['state'] == 'review_required' and item['preview']['fingerprint'] == fingerprint), None)
    if not selected:
        raise ValueError('Select a package from this weekly plan.')
    scope = FLATPAK.fullmatch(package)
    if scope:
        report_id = selected['preview']['action']['parameters']['report_id']
        action = flatpak_preview(policy.store, report_id, *scope.groups())
    else:
        action = apt_preview(package)
    if action.fingerprint() != fingerprint:
        raise ValueError('The simulated changes differ. Review a fresh preview.')
    return policy.request(action, review_guard=guard)
