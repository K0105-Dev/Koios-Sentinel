"""Durable, observation-only weekly scanning; no due work is lost on deferral."""
from contextlib import contextmanager
from datetime import datetime, timedelta
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid

from .policy import Policy
from .scanner import scan, utcnow

LOCAL_FILESYSTEMS = frozenset(('ext2', 'ext3', 'ext4', 'btrfs', 'xfs', 'f2fs', 'jfs',
                              'reiserfs', 'vfat', 'exfat', 'ntfs', 'ntfs3', 'iso9660', 'udf'))


def ac_power(directory=Path('/sys/class/power_supply')):
    """Only an online system input establishes AC; absent sensors remain unknown."""
    try:
        supplies = list(Path(directory).iterdir())
        offline = False
        for supply in supplies:
            kind = (supply / 'type').read_text().strip()
            scope = (supply / 'scope').read_text().strip() if (supply / 'scope').exists() else 'System'
            if scope == 'Device' or kind not in ('Mains', 'USB', 'USB_C', 'USB_PD', 'Wireless'):
                continue
            value = (supply / 'online').read_text().strip()
            if value == '1':
                return 'ac'
            if value != '0':
                return 'unknown'
            offline = True
        return 'battery' if offline else 'unknown'
    except OSError:
        return 'unknown'


def resource_reason():
    try:
        cpus = len(os.sched_getaffinity(0))
        if not cpus or os.getloadavg()[0] / cpus > 0.75:
            return 'high_load'
        fields = {}
        for line in Path('/proc/meminfo').read_text().splitlines():
            key, value = line.split(':', 1)
            fields[key] = int(value.split()[0]) * 1024
        total, available = fields['MemTotal'], fields['MemAvailable']
        if total <= 0 or not 0 <= available <= total:
            return 'resource_evidence_unavailable'
        if available < max(512 * 1024 * 1024, total // 10):
            return 'memory_pressure'
    except (OSError, ValueError, KeyError, IndexError):
        return 'resource_evidence_unavailable'
    return None


def mount_path(value):
    decoded = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)
    if not decoded.startswith('/') or '\x00' in decoded or '..' in Path(decoded).parts:
        raise ValueError('Invalid mount path')
    return Path(decoded)


def mount_exclusions(path=Path('/proc/self/mountinfo'), *, private=None):
    """Unknown, remote and pseudo filesystems are excluded, including nested mounts."""
    with Path(path).open() as source:
        text = source.read(4 * 1024 * 1024 + 1)
    if len(text) > 4 * 1024 * 1024:
        raise ValueError('Mount listing exceeded its limit')
    mounts, excluded = [], {'/proc', '/sys', '/dev', '/run'}
    for line in text.splitlines():
        left, separator, right = line.partition(' - ')
        fields, details = left.split(), right.split()
        if not separator or len(fields) < 6 or len(details) < 3:
            raise ValueError('Unrecognized mount listing')
        target = mount_path(fields[4])
        # Pseudo-filesystems can expose non-path roots such as socket:[id].
        if details[0] not in LOCAL_FILESYSTEMS:
            excluded.add(str(target))
        else:
            mounts.append((target, fields[2], mount_path(fields[3])))
    if '/' in excluded:
        return sorted(excluded)
    if not any(target == Path('/') for target, _, _ in mounts):
        raise ValueError('Root mount unavailable')
    if private is not None:
        # Translate the state path into filesystem coordinates, then back
        # through every bind mount of that device, including parent aliases.
        private = Path(private).resolve()
        excluded.add(str(private))
        owners = [row for row in mounts if private.is_relative_to(row[0])]
        depth = max(len(target.parts) for target, _, _ in owners)
        for target, device, root in owners:
            if len(target.parts) != depth:
                continue
            location = root / private.relative_to(target)
            for alias, source, base in mounts:
                if device != source:
                    continue
                if location.is_relative_to(base):
                    excluded.add(str(alias / location.relative_to(base)))
                elif base.is_relative_to(location):
                    excluded.add(str(alias))
    return sorted(excluded)


@contextmanager
def exclusive(path):
    with Path(path).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Jobs:
    def __init__(self, store, *, scanner=scan, power=ac_power, resources=resource_reason,
                 mounts=None, clock=utcnow):
        self.store, self.scanner = store, scanner
        self.power, self.resources, self.clock = power, resources, clock
        self.mounts = mounts if mounts is not None else lambda: mount_exclusions(private=store.directory)
        self.cancel_requested = False
        self.policy = Policy(store)
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS scheduled_jobs (
                    name TEXT PRIMARY KEY, enabled INTEGER NOT NULL, scopes TEXT NOT NULL,
                    next_due TEXT NOT NULL, state TEXT NOT NULL, reason TEXT, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS job_runs (
                    id TEXT PRIMARY KEY, job TEXT NOT NULL, started_at TEXT NOT NULL,
                    finished_at TEXT, state TEXT NOT NULL, reason TEXT, reports TEXT NOT NULL);
            ''')

    def configure(self, scopes):
        scopes = list(dict.fromkeys(os.path.abspath(os.path.expanduser(str(p))) for p in scopes))
        if not scopes or any('\x00' in p or '\n' in p or '\r' in p for p in scopes):
            raise ValueError('At least one valid absolute scan scope is required')
        # Configuration cannot change underneath the running worker.
        try:
            with exclusive(self.store.directory / 'jobs.lock'), self.store.connect() as db:
                db.execute('''INSERT INTO scheduled_jobs VALUES ('weekly_scan', 1, ?, ?, 'due', NULL, ?)
                    ON CONFLICT(name) DO UPDATE SET enabled=1, scopes=excluded.scopes,
                    next_due=excluded.next_due, state='due', reason=NULL, updated_at=excluded.updated_at''',
                    (json.dumps(scopes), self.clock(), self.clock()))
                Policy._audit(db, 'weekly_scan_configured', details={'scope_count': len(scopes)})
        except BlockingIOError as exc:
            raise ValueError('A scheduled worker is active; retry configuration after it stops') from exc
        return self.status()

    def disable(self):
        # Worker observes this flag at its next safe cancellation point.
        with self.store.connect() as db:
            db.execute("UPDATE scheduled_jobs SET enabled=0, updated_at=? WHERE name='weekly_scan'", (self.clock(),))
            Policy._audit(db, 'weekly_scan_disabled')
        return self.status()

    def status(self):
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            rows = [dict(row) for row in db.execute('SELECT * FROM scheduled_jobs ORDER BY name')]
            runs = [dict(row) for row in db.execute('SELECT * FROM job_runs ORDER BY started_at DESC LIMIT 20')]
        for row in rows:
            row['scopes'] = json.loads(row['scopes'])
            row['enabled'] = bool(row['enabled'])
        for row in runs:
            row['reports'] = json.loads(row['reports'])
        return {'jobs': rows, 'runs': runs}

    def gate(self, controls):
        if self.cancel_requested:
            return 'worker_stopping'
        reason = controls()
        if reason:
            return reason
        with self.store.connect() as db:
            row = db.execute("SELECT enabled FROM scheduled_jobs WHERE name='weekly_scan'").fetchone()
        if not row or not row[0]:
            return 'disabled'
        power = self.power()
        if power != 'ac':
            return 'battery' if power == 'battery' else 'power_evidence_unavailable'
        return self.resources()

    def _defer(self, reason, run_id=None):
        with self.store.connect() as db:
            db.execute("UPDATE scheduled_jobs SET state='deferred', reason=?, updated_at=? WHERE name='weekly_scan'",
                       (reason, self.clock()))
            if run_id:
                db.execute("UPDATE job_runs SET state='deferred', reason=?, finished_at=? WHERE id=?",
                           (reason, self.clock(), run_id))
        return {'state': 'deferred', 'reason': reason}

    def run(self):
        try:
            with exclusive(self.store.directory / 'jobs.lock'):
                from .maintenance import plan
                planning = next((item for item in self.status()['jobs']
                                 if item['name'] == 'weekly_update_plan' and item['enabled']), None)
                if not planning:
                    return self._run()
                update = plan(self, planning)
                scan_result = self._run()
                if scan_result['state'] == 'disabled':
                    return update
                return dict(scan_result, update_plan=update)
        except BlockingIOError:
            return {'state': 'deferred', 'reason': 'worker_active'}

    def _run(self):
        # Acquiring the process lock is authoritative proof that an old worker no longer owns it.
        with self.store.connect() as db:
            interrupted = db.execute("UPDATE job_runs SET state='interrupted', reason='worker_exited', finished_at=? WHERE state='running'", (self.clock(),)).rowcount
            if interrupted:
                Policy._audit(db, 'scheduled_scan_interrupted', details={'runs': interrupted})
            db.execute('DELETE FROM job_runs WHERE finished_at < ?',
                       ((datetime.fromisoformat(self.clock()) - timedelta(days=30)).isoformat(),))
        status = [item for item in self.status()['jobs'] if item['name'] == 'weekly_scan']
        if not status or not status[0]['enabled']:
            return {'state': 'disabled'}
        job = status[0]
        if job['next_due'] > self.clock():
            return {'state': 'not_due', 'next_due': job['next_due']}
        controls = self.policy.scan_controls()
        reason = self.gate(controls)
        if reason:
            return self._defer(reason)
        try:
            exclusions = self.mounts()
        except (OSError, ValueError):
            return self._defer('mount_evidence_unavailable')
        if '/' in exclusions:
            return self._defer('root_filesystem_unsupported')
        exclusions = sorted(set(exclusions + [str(self.store.directory.resolve())]))
        try:
            with exclusive(self.store.directory / 'scan.lock'):
                return self._scan(job, exclusions, controls)
        except BlockingIOError:
            return self._defer('scan_active')

    def _scan(self, job, exclusions, controls):
        run_id, reports = str(uuid.uuid4()), []
        with self.store.connect() as db:
            db.execute("INSERT INTO job_runs VALUES (?, 'weekly_scan', ?, NULL, 'running', NULL, '[]')", (run_id, self.clock()))
            db.execute("UPDATE scheduled_jobs SET state='running', reason=NULL, updated_at=? WHERE name='weekly_scan'", (self.clock(),))
        next_check = 0
        def stop_reason(force=False):
            nonlocal next_check
            if not force and time.monotonic() < next_check:
                return None
            next_check = time.monotonic() + 1
            reason = self.gate(controls)
            if reason:
                return reason
            try:
                current = sorted(set(self.mounts() + [str(self.store.directory.resolve())]))
            except (OSError, ValueError):
                return 'mount_evidence_unavailable'
            return 'mount_scope_changed' if current != exclusions else None
        for attempt in (1, 2):
            reason = stop_reason(force=True)
            if reason:
                return self._defer(reason, run_id)
            result = self.scanner(job['scopes'], timeout=4 * 3600,
                                  excluded_roots=exclusions, stop_reason=stop_reason)
            result.update(attempt=attempt, job='weekly_scan', job_run_id=run_id)
            reports.append(result['id'])
            with self.store.connect() as db:
                self.store.insert_report(db, result)
                db.execute('UPDATE job_runs SET reports=? WHERE id=?', (json.dumps(reports), run_id))
            if result.get('deferred_reason'):
                return self._defer(result['deferred_reason'], run_id)
            if result['status'] != 'failed':
                break
        now = datetime.fromisoformat(self.clock())
        next_due = (now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=7 - now.weekday())).isoformat()
        with self.store.connect() as db:
            db.execute("UPDATE job_runs SET state=?, finished_at=? WHERE id=?", (result['status'], self.clock(), run_id))
            db.execute("UPDATE scheduled_jobs SET state=?, reason=NULL, next_due=?, updated_at=? WHERE name='weekly_scan'",
                       (result['status'], next_due, self.clock()))
            Policy._audit(db, 'weekly_scan_finished', details={'run_id': run_id, 'status': result['status'], 'attempts': len(reports)})
        self.store.prune()
        return {'state': result['status'], 'reports': reports, 'next_due': next_due}
