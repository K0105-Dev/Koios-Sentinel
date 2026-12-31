"""Read-only integrity snapshots and explicit, immutable owner baselines.

Hashes are comparison evidence, not proof that a potentially compromised host is trusted.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import fcntl
import json
import os
from pathlib import Path
import stat
import sqlite3
import uuid
import time

from .file_events import FileEvents
from .events import new_report, finish_report
from .policy import Policy
from .scanner import utcnow
from .watchdog import watcher_progress

DEFAULT_MAX_BYTES = 16 * 1024 * 1024


def file_record(path, max_bytes):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('Not a regular file')
        if before.st_size > max_bytes:
            raise ValueError('File exceeds integrity size limit')
        digest = hashlib.sha256()
        read = 0
        while chunk := source.read(min(65536, max_bytes + 1 - read)):
            read += len(chunk)
            if read > max_bytes:
                raise ValueError('File grew beyond integrity size limit')
            digest.update(chunk)
        after = os.fstat(source.fileno())
        current = os.lstat(path)
        attributes = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_uid', 'st_gid')
        if any(getattr(before, name) != getattr(after, name) or getattr(after, name) != getattr(current, name)
               for name in attributes):
            raise ValueError('File changed while being read')
        return {'sha256': digest.hexdigest(), 'size': after.st_size,
                'mode': stat.S_IMODE(after.st_mode), 'uid': after.st_uid, 'gid': after.st_gid,
                'mtime_ns': after.st_mtime_ns}


def snapshot(scopes, max_bytes=DEFAULT_MAX_BYTES, events=None):
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError('Integrity size limit must be positive')
    scope = list(dict.fromkeys(os.path.abspath(os.path.expanduser(str(path))) for path in scopes))
    if not scope:
        raise ValueError('Select at least one integrity scope')
    result = {'scope': scope, 'files': {}, 'skipped': [], 'max_bytes': max_bytes}
    visited = set()

    def visit(path):
        name = str(path)
        if name in visited:
            return
        visited.add(name)
        try:
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise ValueError('Symlink excluded from integrity scope')
            if stat.S_ISDIR(mode):
                if events is not None:
                    events.register(path, directory=True)
                with os.scandir(path) as entries:
                    for entry in entries:
                        visit(Path(entry.path))
            elif stat.S_ISREG(mode):
                if events is not None and name in scope:
                    events.register(path, directory=False)
                result['files'][name] = file_record(path, max_bytes)
            else:
                raise ValueError('Special file excluded from integrity scope')
        except (OSError, ValueError, RecursionError) as exc:
            result['skipped'].append({'path': name, 'reason': str(exc), 'kind': 'missing' if isinstance(exc, FileNotFoundError) else 'unavailable'})

    for item in scope:
        visit(Path(item))
    result['skipped'].sort(key=lambda item: item['path'])
    return result


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def compare(baseline, current):
    result = new_report('integrity', baseline['scope'], 'files')
    old, new = baseline['files'], current['files']
    result['coverage'] = {'unit': 'files', 'discovered': len(set(old) | set(new)), 'checked': len(new)}
    result['skipped'] = list(current['skipped'])
    skipped = [Path(item['path']) for item in current['skipped']]
    for name in sorted(set(old) | set(new)):
        if name not in new:
            # Unreadable or absent scope is missing evidence, not a proven deletion.
            if any(item['path'] == name and item.get('kind') == 'missing' for item in current['skipped']):
                result['findings'].append({'path': name, 'kind': 'missing', 'summary': 'Baseline file cannot be found'})
            if any(Path(name) == path or path in Path(name).parents for path in skipped):
                continue
            result['findings'].append({'path': name, 'kind': 'deleted', 'summary': 'Baseline file is absent', 'before': old[name]})
        elif name not in old:
            result['findings'].append({'path': name, 'kind': 'added', 'summary': 'New file outside the accepted baseline', 'after': new[name]})
        else:
            changed = [key for key in old[name] if old[name][key] != new[name][key]]
            if changed:
                result['findings'].append({'path': name, 'kind': 'modified', 'summary': 'Baseline attributes changed',
                                           'changed_attributes': changed, 'before': old[name], 'after': new[name]})
    result['change_counts'] = {kind: sum(item['kind'] == kind for item in result['findings'])
                               for kind in ('added', 'modified', 'deleted', 'missing')}
    result['coverage']['checked'] += result['change_counts']['deleted']
    return finish_report(result)


class Integrity:
    def __init__(self, store):
        self.store = store
        Policy(store)
        with store.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS integrity_baselines (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                fingerprint TEXT NOT NULL, body TEXT NOT NULL, accepted_at TEXT)''')

    def capture(self, scopes, max_bytes=DEFAULT_MAX_BYTES):
        data = snapshot(scopes, max_bytes)
        identifier = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        with self.store.connect() as db:
            db.execute('INSERT INTO integrity_baselines VALUES (?, ?, ?, ?, ?, NULL)',
                       (identifier, now.isoformat(), (now + timedelta(minutes=15)).isoformat(),
                        fingerprint(data), json.dumps(data)))
            Policy._audit(db, 'integrity_baseline_proposed', details={'baseline_id': identifier, 'files': len(data['files']), 'skipped': len(data['skipped'])})
        return self.get(identifier)

    def get(self, identifier):
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            row = db.execute('SELECT * FROM integrity_baselines WHERE id = ?', (identifier,)).fetchone()
        if row is None:
            raise ValueError('Integrity baseline not found')
        result = dict(row)
        result['snapshot'] = json.loads(result.pop('body'))
        if fingerprint(result['snapshot']) != result['fingerprint']:
            raise ValueError('Baseline record failed its integrity check')
        return result

    def accept(self, identifier, displayed_fingerprint):
        baseline = self.get(identifier)
        if baseline['accepted_at']:
            raise ValueError('This baseline is already accepted')
        if baseline['fingerprint'] != displayed_fingerprint or baseline['expires_at'] <= utcnow():
            raise ValueError('Baseline preview changed or expired; capture it again')
        data = baseline['snapshot']
        if data['skipped'] or not data['files']:
            raise ValueError('Cannot accept an empty or incomplete baseline')
        current = snapshot(data['scope'], data['max_bytes'])
        if fingerprint(current) != displayed_fingerprint:
            raise ValueError('Files changed since the preview; capture a new baseline')
        with self.store.connect() as db:
            cursor = db.execute('''UPDATE integrity_baselines SET accepted_at = ?
                WHERE id = ? AND fingerprint = ? AND accepted_at IS NULL AND expires_at > ?''',
                (utcnow(), identifier, displayed_fingerprint, utcnow()))
            if not cursor.rowcount:
                raise ValueError('Baseline acceptance is no longer valid')
            Policy._audit(db, 'integrity_baseline_accepted', details={'baseline_id': identifier, 'fingerprint': displayed_fingerprint})
        return self.get(identifier)

    def check(self, identifier, changes_only=False, events=None, trigger=None):
        self.store.prune()
        Policy(self.store).prune()
        baseline = self.get(identifier)
        if not baseline['accepted_at']:
            raise ValueError('Accept the baseline explicitly before using it')
        data = baseline['snapshot']
        report = compare(data, snapshot(data['scope'], data['max_bytes'], events))
        if events is not None:
            report.update(trigger=trigger, event_watches=events.status())
            if events.unavailable or not events.watched:
                report['limitations'] = ['Some filesystem notifications are unavailable. Periodic checks continue.']
        report['baseline_id'] = identifier
        state_key = 'integrity_last_result:' + identifier
        observation = {key: report[key] for key in ('status', 'coverage', 'findings', 'skipped', 'errors')}
        digest = fingerprint(observation)
        watch_key = 'integrity_watch_status:' + identifier
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM settings WHERE key='emergency_stop' AND value!='false'").fetchone():
                if changes_only:
                    return None
                raise InterruptedError('Emergency stop is active')
            settings = dict(db.execute('SELECT key,value FROM settings WHERE key IN (?,?)', (state_key, watch_key)))
            changed = settings.get(state_key) != json.dumps(digest)
            watches = json.dumps(report.get('event_watches'), sort_keys=True)
            if changes_only and not changed and (events is None or settings.get(watch_key) == watches):
                return None
            if changed and (report['findings'] or report['skipped']):
                report['integrity_alert'] = True
            self.store.insert_report(db, report)
            db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)', (state_key, json.dumps(digest)))
            if events is not None:
                db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)', (watch_key, watches))
        return report

    def list(self):
        with self.store.connect() as db:
            return [{'id': row[0], 'created_at': row[1], 'accepted_at': row[2], 'fingerprint': row[3]}
                    for row in db.execute('SELECT id, created_at, accepted_at, fingerprint FROM integrity_baselines ORDER BY created_at DESC')]

    def watch(self, identifier, interval=60):
        if type(interval) is not int or not 1 <= interval <= 3600:
            raise ValueError('Watch interval must be between 1 and 3600 seconds')
        baseline = self.get(identifier)
        if not baseline['accepted_at']:
            raise ValueError('Accept the baseline explicitly before using it')
        state = self.store.directory.resolve()
        for scope in baseline['snapshot']['scope']:
            path = Path(scope).resolve()
            if state.is_relative_to(path) or path.is_relative_to(state):
                raise ValueError('Watch scope overlaps the Koios state directory')
        # Serialize watchers for the same baseline; filename derives from a validated UUID.
        lock_id = str(uuid.UUID(identifier))
        with (self.store.directory / ('integrity-' + lock_id + '.lock')).open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError('A watcher already owns this baseline') from exc
            watcher_progress(self.store, identifier, interval, 'starting')
            try:
                trigger = 'initial'
                while True:
                    if self.store.setting('emergency_stop', False):
                        watcher_progress(self.store, identifier, interval, 'paused')
                        time.sleep(interval)
                        trigger = 'resume'
                        continue
                    with FileEvents() as events:
                        result = self.check(identifier, changes_only=True, events=events, trigger=trigger)
                        state = 'polling' if events.unavailable or not events.watched else 'monitoring'
                        watcher_progress(self.store, identifier, interval, state)
                        if result is not None:
                            yield result
                        trigger = events.wait(interval)
            except (KeyboardInterrupt, GeneratorExit, SystemExit):
                watcher_progress(self.store, identifier, interval, 'stopped')
                raise
            except Exception:
                watcher_progress(self.store, identifier, interval, 'failed')
                raise
